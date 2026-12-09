using DarkModeForms;
using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System;

namespace MinimalFirewall
{
    public static partial class AdminTaskService
    {
        public static void ResetFirewall() =>
            ResetFirewall(new WindowsFirewallPolicyAdminBackend());

        public static void ResetFirewall(IFirewallPolicyAdminBackend backend) =>
            ResetFirewall(backend, (message, title, buttons, icon) => Messenger.MessageBox(message, title, buttons, icon));

        public static void ResetFirewall(
            IFirewallPolicyAdminBackend backend,
            Action<string, string, MessageBoxButtons, MessageBoxIcon> showMessageBox)
        {
            ArgumentNullException.ThrowIfNull(backend);
            ArgumentNullException.ThrowIfNull(showMessageBox);

            var result = backend.ResetFirewall();
            if (result.Succeeded)
            {
                return;
            }

            string error = result.Exception?.Message
                ?? result.Error
                ?? "Unknown error.";

            AppLog.Report($"[AdminTask ERROR] Firewall reset failed: {error}");
            showMessageBox(
                $"Could not reset Windows Firewall.\n\nError: {error}",
                "Error",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error);
        }

        private static readonly IWfpAuditPolicyBackend WfpAuditPolicyBackend = new DelegateWfpAuditPolicyBackend(
            ReadAuditPolicyForLease,
            SetFailureAuditingForCoordinator);

        private static readonly WfpAuditPolicyCoordinator WfpAuditPolicyCoordinator = new(
            WfpAuditPolicyBackend,
            new FileWfpAuditStateStore(ConfigPathManager.GetConfigPath("wfp-audit-state.json")));

        public static void SetAuditPolicy(bool enable)
        {
            if (enable)
            {
                WfpAuditPolicyCoordinator.EnableWithBaselineTracking();
            }
            else
            {
                WfpAuditPolicyCoordinator.RestoreBaseline();
            }
        }

        private sealed class DelegateWfpAuditPolicyBackend : IWfpAuditPolicyBackend
        {
            private readonly Func<Guid, uint> _readPolicy;
            private readonly Func<Guid, bool, bool> _setFailureAuditing;

            public DelegateWfpAuditPolicyBackend(
                Func<Guid, uint> readPolicy,
                Func<Guid, bool, bool> setFailureAuditing)
            {
                _readPolicy = readPolicy;
                _setFailureAuditing = setFailureAuditing;
            }

            public bool IsFailureAuditingEnabled(string subcategoryGuid) =>
                (_readPolicy(Guid.Parse(subcategoryGuid)) & AUDIT_FAILURE) == AUDIT_FAILURE;

            public bool SetFailureAuditing(string subcategoryGuid, bool enable) =>
                _setFailureAuditing(Guid.Parse(subcategoryGuid), enable);
        }

        private static bool SetFailureAuditingForCoordinator(Guid subcategoryGuid, bool enable)
        {
            uint current = ReadAuditPolicyForLease(subcategoryGuid);
            uint desired = enable
                ? (current & ~0x00000004u) | AUDIT_FAILURE
                : current & ~AUDIT_FAILURE;

            if (desired == current)
            {
                return true;
            }

            try
            {
                WriteAuditPoliciesForLease(
                    [new AuditPolicySetting(subcategoryGuid, desired)]);
                return true;
            }
            catch (Exception ex)
            {
                AppLog.Report($"[AdminTask ERROR] AuditSetSystemPolicy failed for {subcategoryGuid}: {ex.Message}. Falling back to auditpol.exe.");
            }

            // Fallback: auditpol.exe is what older versions used, and it manages its own
            // privileges. Some Windows 10 builds refuse the direct API call but accept this.
            if (TrySetFailureAuditingWithAuditPol(subcategoryGuid, enable))
            {
                try
                {
                    bool nowEnabled = (ReadAuditPolicyForLease(subcategoryGuid) & AUDIT_FAILURE) == AUDIT_FAILURE;
                    return nowEnabled == enable;
                }
                catch (Exception ex)
                {
                    AppLog.Report($"[AdminTask ERROR] Could not re-read audit policy for {subcategoryGuid}: {ex.Message}");
                    return false;
                }
            }

            return false;
        }

        private static bool TrySetFailureAuditingWithAuditPol(Guid subcategoryGuid, bool enable)
        {
            try
            {
                var startInfo = new ProcessStartInfo
                {
                    FileName = Path.Combine(Environment.SystemDirectory, "auditpol.exe"),
                    Arguments = $"/set /subcategory:{subcategoryGuid:B} /failure:{(enable ? "enable" : "disable")}",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };

                using var process = Process.Start(startInfo);
                if (process == null)
                {
                    return false;
                }

                // Read both streams asynchronously so a full pipe cannot block the child.
                var stdoutTask = process.StandardOutput.ReadToEndAsync();
                var stderrTask = process.StandardError.ReadToEndAsync();

                if (!process.WaitForExit(10000))
                {
                    try { process.Kill(); } catch { /* already exited */ }
                    AppLog.Report("[AdminTask ERROR] auditpol.exe timed out.");
                    return false;
                }

                if (process.ExitCode != 0)
                {
                    AppLog.Report($"[AdminTask ERROR] auditpol.exe exited with {process.ExitCode}: {stdoutTask.Result} {stderrTask.Result}");
                    return false;
                }

                return true;
            }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
            {
                AppLog.Report($"[AdminTask ERROR] auditpol.exe could not be started: {ex.Message}");
                return false;
            }
        }

        public static bool IsAuditPolicyEnabled()
        {
            var packetDropGuid = new Guid("{0CCE9225-69AE-11D9-BED3-505054503030}");
            var connectionGuid = new Guid("{0CCE9226-69AE-11D9-BED3-505054503030}");

            return IsAuditingEnabledForSubcategory(packetDropGuid) && IsAuditingEnabledForSubcategory(connectionGuid);
        }

        public static bool IsWfpConnectionAuditPolicyEnabled()
        {
            var connectionGuid = new Guid("{0CCE9226-69AE-11D9-BED3-505054503030}");
            return IsAuditingEnabledForSubcategory(connectionGuid);
        }

        private const uint AUDIT_FAILURE = 0x00000002;

        [LibraryImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.U1)]
        private static partial bool AuditQuerySystemPolicy(
            ref Guid pSubCategoryGuids,
            uint PolicyCount,
            out IntPtr ppPolicy
        );

        [LibraryImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.U1)]
        private static partial bool AuditFree(
            IntPtr pBuffer
        );

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.U1)]
        private static extern bool AuditSetSystemPolicy(
            [In, MarshalAs(UnmanagedType.LPArray, SizeParamIndex = 1)] AUDIT_POLICY_INFORMATION[] auditPolicyInformation,
            uint policyCount);

        private static uint ReadAuditPolicyForLease(Guid subcategoryGuid)
        {
            if (!AuditQuerySystemPolicy(ref subcategoryGuid, 1, out IntPtr pPolicy))
            {
                int error = Marshal.GetLastWin32Error();
                throw new System.ComponentModel.Win32Exception(
                    error,
                    $"AuditQuerySystemPolicy failed for WFP subcategory {subcategoryGuid}.");
            }

            try
            {
                return Marshal.PtrToStructure<AUDIT_POLICY_INFORMATION>(pPolicy).AuditingInformation;
            }
            finally
            {
                if (pPolicy != IntPtr.Zero)
                {
                    AuditFree(pPolicy);
                }
            }
        }

        private static void WriteAuditPoliciesForLease(IReadOnlyList<AuditPolicySetting> settings)
        {
            // AuditSetSystemPolicy needs SeSecurityPrivilege to be *enabled* in the token.
            // An elevated administrator holds it, but it is disabled by default, so the call
            // fails with ERROR_PRIVILEGE_NOT_HELD unless it is turned on first.
            TryEnableSecurityPrivilege();

            var nativeSettings = settings.Select(setting => new AUDIT_POLICY_INFORMATION
            {
                AuditSubCategoryGuid = setting.SubcategoryId,
                AuditingInformation = setting.AuditingInformation,
                AuditCategoryGuid = Guid.Empty
            }).ToArray();

            if (!AuditSetSystemPolicy(nativeSettings, (uint)nativeSettings.Length))
            {
                int error = Marshal.GetLastWin32Error();
                throw new System.ComponentModel.Win32Exception(
                    error,
                    "AuditSetSystemPolicy failed while updating Windows Filtering Platform auditing.");
            }
        }

        private const uint SE_PRIVILEGE_ENABLED = 0x00000002;
        private const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
        private const uint TOKEN_QUERY = 0x0008;
        private static int _securityPrivilegeEnabled;

        [StructLayout(LayoutKind.Sequential)]
        private struct LUID
        {
            public uint LowPart;
            public int HighPart;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct TOKEN_PRIVILEGES_SINGLE
        {
            public uint PrivilegeCount;
            public LUID Luid;
            public uint Attributes;
        }

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool LookupPrivilegeValue(string? systemName, string name, out LUID luid);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool AdjustTokenPrivileges(
            IntPtr tokenHandle,
            [MarshalAs(UnmanagedType.Bool)] bool disableAllPrivileges,
            ref TOKEN_PRIVILEGES_SINGLE newState,
            uint bufferLength,
            IntPtr previousState,
            IntPtr returnLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr handle);

        private static void TryEnableSecurityPrivilege()
        {
            if (Volatile.Read(ref _securityPrivilegeEnabled) == 1)
            {
                return;
            }

            IntPtr token = IntPtr.Zero;
            try
            {
                using var currentProcess = Process.GetCurrentProcess();
                if (!OpenProcessToken(currentProcess.Handle, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out token))
                {
                    AppLog.Report($"[AdminTask ERROR] OpenProcessToken failed: {Marshal.GetLastWin32Error()}");
                    return;
                }

                if (!LookupPrivilegeValue(null, "SeSecurityPrivilege", out LUID luid))
                {
                    AppLog.Report($"[AdminTask ERROR] LookupPrivilegeValue failed: {Marshal.GetLastWin32Error()}");
                    return;
                }

                var privileges = new TOKEN_PRIVILEGES_SINGLE
                {
                    PrivilegeCount = 1,
                    Luid = luid,
                    Attributes = SE_PRIVILEGE_ENABLED
                };

                bool adjusted = AdjustTokenPrivileges(token, false, ref privileges, 0, IntPtr.Zero, IntPtr.Zero);
                int error = Marshal.GetLastWin32Error();
                // AdjustTokenPrivileges returns true with ERROR_NOT_ALL_ASSIGNED (1300) when the token lacks the privilege.
                if (adjusted && error == 0)
                {
                    Volatile.Write(ref _securityPrivilegeEnabled, 1);
                }
                else
                {
                    AppLog.Report($"[AdminTask ERROR] Could not enable SeSecurityPrivilege, Win32 error {error}.");
                }
            }
            finally
            {
                if (token != IntPtr.Zero)
                {
                    CloseHandle(token);
                }
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct AUDIT_POLICY_INFORMATION
        {
            public Guid AuditSubCategoryGuid;
            public uint AuditingInformation;
            public Guid AuditCategoryGuid;
        }

        private static bool IsAuditingEnabledForSubcategory(Guid subcategoryGuid)
        {
            if (!AuditQuerySystemPolicy(ref subcategoryGuid, 1, out IntPtr pPolicy))
            {
                int error = Marshal.GetLastWin32Error();
                AppLog.Report($"[AdminTask ERROR] AuditQuerySystemPolicy failed for GUID {subcategoryGuid}, Win32 Error: {error}");
                return false;
            }

            try
            {
                var policyInfo = Marshal.PtrToStructure<AUDIT_POLICY_INFORMATION>(pPolicy);
                return (policyInfo.AuditingInformation & AUDIT_FAILURE) == AUDIT_FAILURE;
            }
            finally
            {
                if (pPolicy != IntPtr.Zero)
                {
                    AuditFree(pPolicy);
                }
            }
        }

        private static void Execute(string arguments, string fileName, out string? output)
        {
            AppLog.Report($"[AdminTask] Preparing to execute: {fileName} {arguments}");
            output = null;
            var startInfo = new ProcessStartInfo()
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardError = true,
                RedirectStandardOutput = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };
            try
            {
                using var process = new Process { StartInfo = startInfo };
                var outputBuilder = new StringBuilder();
                var errorBuilder = new StringBuilder();

                using var outputWaitHandle = new AutoResetEvent(false);
                using var errorWaitHandle = new AutoResetEvent(false);
                process.OutputDataReceived += (sender, e) =>
                {
                    if (e.Data == null)
                    {
                        outputWaitHandle.Set();
                    }
                    else
                    {
                        outputBuilder.AppendLine(e.Data);
                    }
                };
                process.ErrorDataReceived += (sender, e) =>
                {
                    if (e.Data == null)
                    {
                        errorWaitHandle.Set();
                    }
                    else
                    {
                        errorBuilder.AppendLine(e.Data);
                    }
                };

                process.Start();
                process.BeginOutputReadLine();
                process.BeginErrorReadLine();

                if (process.WaitForExit(5000) && outputWaitHandle.WaitOne(5000) && errorWaitHandle.WaitOne(5000))
                {
                    output = outputBuilder.ToString();
                    string errors = errorBuilder.ToString();

                    AppLog.Report($"[AdminTask] Exit Code: {process.ExitCode}");
                    if (!string.IsNullOrWhiteSpace(errors))
                    {
                        Messenger.MessageBox($"An error occurred during an administrative task:\n\n{errors}", "Admin Task Error", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    }
                }
                else
                {
                    AppLog.Report("[AdminTask ERROR] Process timed out or streams did not close.");
                    try
                    {
                        if (!process.HasExited)
                        {
                            process.Kill();
                        }
                    }
                    catch { /* Ignore errors if process already died */ }

                    Messenger.MessageBox("An administrative task timed out and may not have completed successfully.", "Execution Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or ObjectDisposedException or InvalidOperationException)
            {
                AppLog.Report($"[AdminTask FATAL ERROR] {ex}");
                Messenger.MessageBox($"A critical error occurred while trying to run an administrative task:\n\n{ex.Message}", "Execution Exception", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }
    }

    public class StartupService
    {
        private const string RegistryKeyPath = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run";
        private readonly string? _appName;
        private readonly string? _appPath;
        private readonly string _taskName;
        private readonly Func<string, LocationSecurityResult> _checkLocation;

        public StartupService()
            : this(Environment.ProcessPath)
        {
        }

        internal StartupService(string? appPath, Func<string, LocationSecurityResult>? checkLocation = null)
        {
            _appName = Assembly.GetExecutingAssembly().GetName().Name;
            _appPath = appPath;
            _checkLocation = checkLocation ?? (path => SecureLocationInspector.CheckExecutable(path));
            if (_appName != null)
            {
                _taskName = _appName + " Startup";
            }
            else
            {
                _taskName = "MinimalFirewall Startup";
            }
        }

        /// <summary>
        /// Whether a standard user could change the executable or its folder. The startup task
        /// runs it with the highest privileges and no UAC prompt, so it must not be created then.
        /// </summary>
        public LocationSecurityResult CheckExecutableLocation()
            => string.IsNullOrEmpty(_appPath)
                ? LocationSecurityResult.Insecure("The program path is unknown.")
                : _checkLocation(_appPath);

        /// <summary>
        /// Creates or removes the logon task. Returns false when the task was not created because
        /// the executable's location is not protected (see <see cref="CheckExecutableLocation"/>).
        /// </summary>
        public bool SetStartup(bool isEnabled)
        {
            if (string.IsNullOrEmpty(_appName) || string.IsNullOrEmpty(_appPath))
            {
                return false;
            }

            try
            {
                using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(RegistryKeyPath, true);
                if (key?.GetValue(_appName) != null)
                {
                    key.DeleteValue(_appName, false);
                }
            }
            catch (Exception ex)
            {
                AppLog.Report($"[Startup] Failed to remove old registry key: {ex.Message}");
            }

            if (isEnabled)
            {
                var location = CheckExecutableLocation();
                if (!location.IsSecure)
                {
                    AppLog.Current.Warning("Startup", $"Not creating the elevated logon task: {location.Problem}");
                    return false;
                }

                string arguments = $"/create /tn \"{_taskName}\" /tr \"\\\"{_appPath}\\\" -tray\" /sc onlogon /rl highest /f";
                Execute("schtasks.exe", arguments, out _, out _);
            }
            else
            {
                string arguments = $"/delete /tn \"{_taskName}\" /f";
                Execute("schtasks.exe", arguments, out _, out _);
            }

            return true;
        }

        /// <summary>Executable path the logon task starts, or null when there is no task or it cannot be read.</summary>
        public string? GetStartupTaskExecutablePath()
        {
            if (string.IsNullOrEmpty(_taskName))
            {
                return null;
            }

            string arguments = $"/query /tn \"{_taskName}\" /v /fo CSV /nh";
            Execute("schtasks.exe", arguments, out string? output, out string? error);

            if (!string.IsNullOrEmpty(error) || string.IsNullOrEmpty(output))
            {
                AppLog.Report($"[Startup] Could not query task '{_taskName}'. It might not exist. Error: {error}");
                return null;
            }

            return ParseTaskExecutablePath(output);
        }

        internal static string? ParseTaskExecutablePath(string output)
        {
            foreach (var part in output.Split('"'))
            {
                if (part.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                {
                    return part;
                }
            }

            return null;
        }

        /// <summary>Whether the logon task starts this executable (not another copy).</summary>
        public bool StartupTaskTargetsThisExecutable()
        {
            if (string.IsNullOrEmpty(_appPath))
            {
                return false;
            }

            string? storedPath = GetStartupTaskExecutablePath();
            return storedPath != null &&
                   PathResolver.NormalizePath(storedPath).Equals(PathResolver.NormalizePath(_appPath), StringComparison.OrdinalIgnoreCase);
        }

        public void VerifyAndCorrectStartupTaskPath()
        {
            if (string.IsNullOrEmpty(_taskName) || string.IsNullOrEmpty(_appPath))
            {
                return;
            }

            try
            {
                string? storedPath = GetStartupTaskExecutablePath();
                if (string.IsNullOrEmpty(storedPath))
                {
                    return;
                }

                string normalizedStoredPath = PathResolver.NormalizePath(storedPath);
                string normalizedCurrentPath = PathResolver.NormalizePath(_appPath);

                if (!normalizedStoredPath.Equals(normalizedCurrentPath, StringComparison.OrdinalIgnoreCase))
                {
                    // SetStartup refuses an unprotected location, so a portable copy can never
                    // take the task over from an installed one.
                    AppLog.Report($"[Startup] Mismatch detected. Stored: '{normalizedStoredPath}', Current: '{normalizedCurrentPath}'. Correcting task.");
                    SetStartup(true);
                }
            }
            catch (Exception ex)
            {
                AppLog.Report($"[Startup] Error during startup path verification: {ex.Message}");
            }
        }

        private static void Execute(string fileName, string arguments, out string output, out string error)
        {
            ProcessHelper.RunHiddenCommand(fileName, arguments, out output, out error);
            if (!string.IsNullOrEmpty(error))
            {
                AppLog.Report($"[Startup ERROR]: {error}");
            }
        }
    }

    public static class ProcessHelper
    {
        internal static string GetWindowsSystemExecutablePath(string executableName) =>
            CombineWindowsExecutablePath(Environment.SystemDirectory, executableName);

        /// <summary>
        /// Windows PowerShell 5.1. It is not in System32 itself but in
        /// System32\WindowsPowerShell\v1.0, which the search path normally hides.
        /// </summary>
        internal static string GetWindowsPowerShellPath() =>
            Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");

        internal static string GetWindowsDirectoryExecutablePath(string executableName) =>
            CombineWindowsExecutablePath(Environment.GetFolderPath(Environment.SpecialFolder.Windows), executableName);

        internal static string ResolveExecutablePath(string fileName)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(fileName);

            string resolvedPath;
            if (Path.IsPathRooted(fileName))
            {
                if (!Path.IsPathFullyQualified(fileName))
                {
                    throw new ArgumentException(
                        "A rooted executable path must be fully qualified.",
                        nameof(fileName));
                }

                bool hasUncPrefix = fileName.Length >= 2 &&
                    fileName[0] == '\\' && fileName[1] == '\\';
                bool isExtendedPath = fileName.Length >= 4 &&
                    hasUncPrefix && fileName[2] == '?' && fileName[3] == '\\';
                bool isExtendedUnc = isExtendedPath &&
                    fileName.AsSpan(4).StartsWith("UNC\\", StringComparison.OrdinalIgnoreCase);
                bool isDevicePath = hasUncPrefix &&
                    fileName.Length >= 4 && fileName[2] == '.' && fileName[3] == '\\';
                bool isUncPath = (hasUncPrefix && !isExtendedPath) || isExtendedUnc || isDevicePath;

                if (isUncPath)
                {
                    throw new ArgumentException(
                        "Executing a system command from a UNC or device path is not allowed.",
                        nameof(fileName));
                }

                resolvedPath = Path.GetFullPath(fileName);
            }
            else
            {
                // Bare executable names are resolved only against the trusted Windows system directory.
                resolvedPath = GetWindowsSystemExecutablePath(fileName);
            }

            if (!Path.IsPathFullyQualified(resolvedPath))
            {
                throw new InvalidOperationException("The resolved executable path is not fully qualified.");
            }

            return resolvedPath;
        }

        private static string CombineWindowsExecutablePath(string directory, string executableName)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(directory);
            ArgumentException.ThrowIfNullOrWhiteSpace(executableName);

            if (Path.IsPathRooted(executableName)
                || !string.Equals(Path.GetFileName(executableName), executableName, StringComparison.Ordinal)
                || executableName is "." or ".."
                || !executableName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                throw new ArgumentException("A Windows executable file name without a directory is required.", nameof(executableName));
            }

            if (!Path.IsPathFullyQualified(directory))
            {
                throw new InvalidOperationException("The Windows executable directory is not an absolute path.");
            }

            return Path.Combine(directory, executableName);
        }

        internal static ProcessStartInfo CreateExplorerSelectStartInfo(string targetPath)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(targetPath);

            var startInfo = new ProcessStartInfo(GetWindowsDirectoryExecutablePath("explorer.exe"))
            {
                UseShellExecute = false,
                CreateNoWindow = true
            };
            startInfo.ArgumentList.Add("/select,");
            startInfo.ArgumentList.Add(targetPath.Trim('"'));

            return startInfo;
        }
        public static void RunHiddenCommand(string fileName, string arguments, out string output, out string error)
        {
            output = string.Empty;
            error = string.Empty;

            try
            {
                string safePath = ResolveExecutablePath(fileName);
                if (!File.Exists(safePath))
                {
                    error = $"Executable not found or inaccessible: {Path.GetFileName(safePath)}";
                    AppLog.Report($"[ProcessHelper WARN] {error}");
                    return;
                }

                AppLog.Report($"[ProcessHelper] Executing: {safePath} {arguments}");

                var startInfo = new ProcessStartInfo
                {
                    FileName = safePath,
                    Arguments = arguments,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardError = true,
                    RedirectStandardOutput = true,
                    StandardOutputEncoding = Encoding.UTF8,
                    StandardErrorEncoding = Encoding.UTF8,
                };

                using var process = new Process { StartInfo = startInfo };
                if (!process.Start())
                {
                    error = "Failed to start process.";
                    return;
                }

                // Drain both redirected streams concurrently. Reading one stream to completion
                // before starting the other can deadlock when the child fills the unread pipe.
                Task<string> outputTask = process.StandardOutput.ReadToEndAsync();
                Task<string> errorTask = process.StandardError.ReadToEndAsync();
                Task exitTask = process.WaitForExitAsync();
                Task completionTask = Task.WhenAll(outputTask, errorTask, exitTask);

                if (Task.WhenAny(
                        completionTask,
                        Task.Delay(TimeSpan.FromSeconds(5))).GetAwaiter().GetResult() != completionTask)
                {
                    AppLog.Report("[ProcessHelper ERROR] Process timed out; terminating the process tree.");
                    try
                    {
                        if (!process.HasExited)
                        {
                            process.Kill(entireProcessTree: true);
                        }
                    }
                    catch (Exception killException) when (
                        killException is InvalidOperationException or
                        System.ComponentModel.Win32Exception or
                        System.NotSupportedException)
                    {
                        AppLog.Report(
                            $"[ProcessHelper ERROR] Could not terminate timed-out process: {killException.Message}");
                    }

                    try
                    {
                        process.WaitForExit(1000);
                    }
                    catch (InvalidOperationException)
                    {
                        // The process may have exited while it was being terminated.
                    }

                    Task readersTask = Task.WhenAll(outputTask, errorTask);
                    _ = Task.WhenAny(
                        readersTask,
                        Task.Delay(TimeSpan.FromSeconds(1))).GetAwaiter().GetResult();

                    output = outputTask.Status == TaskStatus.RanToCompletion
                        ? outputTask.Result
                        : string.Empty;
                    string capturedError = errorTask.Status == TaskStatus.RanToCompletion
                        ? errorTask.Result
                        : string.Empty;
                    error = string.IsNullOrWhiteSpace(capturedError)
                        ? "Process timed out after 5 seconds."
                        : $"Process timed out after 5 seconds. {capturedError}";
                    return;
                }

                completionTask.GetAwaiter().GetResult();
                output = outputTask.Result;
                error = errorTask.Result;
            }
            catch (Exception ex)
            {
                output = string.Empty;
                error = ex.Message;
                AppLog.Report($"[ProcessHelper FATAL ERROR] {ex.Message}");
            }
        }
    }
}
