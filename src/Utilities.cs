using System.Diagnostics.CodeAnalysis;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Net;

namespace MinimalFirewall
{
    public delegate bool TryParseHandler<T>(string value, [NotNullWhen(true)] out T? result);

    public static class ParsingUtility
    {
        public static List<T> ParseStringToList<T>(string? input, TryParseHandler<T> tryParse)
        {
            if (string.IsNullOrEmpty(input) || input.Trim() == "*")
            {
                return [];
            }
            var results = new List<T>();
            var parts = input.Split(',');
            foreach (var part in parts)
            {
                if (tryParse(part.Trim(), out T? result) && result != null)
                {
                    results.Add(result);
                }
            }
            return results;
        }
    }

    public static class ValidationUtility
    {
        private static readonly HashSet<string> _reservedKeywords = new(StringComparer.OrdinalIgnoreCase)
        {
            "LocalSubnet", "DNS", "DHCP", "WINS", "DefaultGateway"
        };

        public static bool ValidatePortString(string portString, out string errorMessage)
        {
            errorMessage = string.Empty;
            if (string.IsNullOrWhiteSpace(portString) || portString == "*")
            {
                return true;
            }

            var parts = portString.Split(',');
            foreach (var part in parts)
            {
                var trimmedPart = part.Trim();
                if (string.IsNullOrEmpty(trimmedPart))
                {
                    continue;
                }

                if (trimmedPart.Contains('-'))
                {
                    var rangeParts = trimmedPart.Split('-');
                    if (rangeParts.Length != 2 ||
                        !ushort.TryParse(rangeParts[0], out ushort start) ||
                        !ushort.TryParse(rangeParts[1], out ushort end) ||
                        start > end)
                    {
                        errorMessage = $"Invalid port range '{trimmedPart}'. Must be in 'start-end' format (e.g., 80-88).";
                        return false;
                    }
                }
                else if (!ushort.TryParse(trimmedPart, out _))
                {
                    errorMessage = $"Invalid port number '{trimmedPart}'. Must be a number between 0 and 65535.";
                    return false;
                }
            }
            return true;
        }

        public static bool ValidateAddressString(string addressString, out string errorMessage)
        {
            errorMessage = string.Empty;
            if (string.IsNullOrWhiteSpace(addressString) || addressString == "*")
            {
                return true;
            }

            var parts = addressString.Split(',');
            foreach (var part in parts)
            {
                var trimmedPart = part.Trim();
                if (string.IsNullOrEmpty(trimmedPart))
                {
                    continue;
                }

                if (_reservedKeywords.Contains(trimmedPart))
                {
                    continue;
                }

                if (!IPAddress.TryParse(trimmedPart, out _) && !TypedObjects.IPAddressRange.TryParse(trimmedPart, out _))
                {
                    errorMessage = $"Invalid IP address, range, or keyword: '{trimmedPart}'.";
                    return false;
                }
            }
            return true;
        }

        public static bool ValidateIcmpString(string icmpString, out string errorMessage)
        {
            errorMessage = string.Empty;
            if (string.IsNullOrWhiteSpace(icmpString) || icmpString == "*")
            {
                return true;
            }

            var parts = icmpString.Split(',');
            foreach (var part in parts)
            {
                var trimmedPart = part.Trim();
                if (string.IsNullOrEmpty(trimmedPart))
                {
                    continue;
                }

                var icmpParts = trimmedPart.Split(':');
                if (icmpParts.Length > 2)
                {
                    errorMessage = $"Invalid ICMP format '{trimmedPart}'. Use 'type' or 'type:code'.";
                    return false;
                }

                if (!byte.TryParse(icmpParts[0], out _))
                {
                    errorMessage = $"Invalid ICMP type '{icmpParts[0]}'. Must be a number between 0 and 255.";
                    return false;
                }

                if (icmpParts.Length == 2 && !byte.TryParse(icmpParts[1], out _))
                {
                    errorMessage = $"Invalid ICMP code '{icmpParts[1]}'. Must be a number between 0 and 255.";
                    return false;
                }
            }
            return true;
        }
    }


    public static partial class PathResolver
    {
        private static readonly Dictionary<string, string> _deviceMap = [];
        private static readonly Dictionary<string, string> _envVarMap = [];

        static PathResolver()
        {
            try
            {
                var driveLetters = Directory.GetLogicalDrives().Select(d => d[0..2]);
                foreach (var drive in driveLetters)
                {
                    var targetPath = new StringBuilder(4096);
                    if (QueryDosDevice(drive, targetPath, targetPath.Capacity) != 0)
                    {
                        string rawDevicePath = targetPath.ToString();
                        int nullIndex = rawDevicePath.IndexOf('\0');
                        if (nullIndex >= 0)
                        {
                            rawDevicePath = rawDevicePath.Substring(0, nullIndex);
                        }
                        rawDevicePath = rawDevicePath.Trim().TrimEnd('\\');
                        if (!string.IsNullOrEmpty(rawDevicePath))
                        {
                            _deviceMap[rawDevicePath] = drive;
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                AppLog.Report($"[WARN] PathResolver failed to build DOS device map: {ex.Message}");
            }

            // Tokens must be REAL Windows environment variables: import expands them
            // via Environment.ExpandEnvironmentVariables, so enum member names like
            // %LocalApplicationData% would survive as literals and break the rule.
            var specialFolders = new (Environment.SpecialFolder Folder, string EnvVar)[]
            {
                (Environment.SpecialFolder.UserProfile, "%USERPROFILE%"),
                (Environment.SpecialFolder.ApplicationData, "%APPDATA%"),
                (Environment.SpecialFolder.LocalApplicationData, "%LOCALAPPDATA%"),
                (Environment.SpecialFolder.CommonApplicationData, "%ProgramData%"),
                (Environment.SpecialFolder.System, @"%SystemRoot%\System32"),
                (Environment.SpecialFolder.ProgramFiles, "%ProgramFiles%"),
                (Environment.SpecialFolder.ProgramFilesX86, "%ProgramFiles(x86)%"),
                (Environment.SpecialFolder.Windows, "%SystemRoot%")
            };
            foreach (var (folder, envVar) in specialFolders)
            {
                try
                {
                    string path = Environment.GetFolderPath(folder, Environment.SpecialFolderOption.DoNotVerify);
                    if (!string.IsNullOrEmpty(path))
                    {
                        _envVarMap[path] = envVar;
                    }
                }
                catch (Exception ex)
                {
                    AppLog.Report($"[WARN] PathResolver failed to map special folder {folder}: {ex.Message}");
                }
            }
        }

        public static string ConvertToEnvironmentPath(string absolutePath)
        {
            if (string.IsNullOrEmpty(absolutePath))
            {
                return absolutePath;
            }

            if (IsKernelProgram(absolutePath))
            {
                return "System";
            }

            foreach (var kvp in _envVarMap.OrderByDescending(x => x.Key.Length))
            {
                if (absolutePath.StartsWith(kvp.Key, StringComparison.OrdinalIgnoreCase))
                {
                    return kvp.Value + absolutePath.Substring(kvp.Key.Length);
                }
            }

            return absolutePath;
        }

        public static string ConvertFromEnvironmentPath(string environmentPath)
        {
            if (string.IsNullOrEmpty(environmentPath))
            {
                return environmentPath;
            }

            if (IsKernelProgram(environmentPath))
            {
                return "System";
            }

            try
            {
                string expanded = Environment.ExpandEnvironmentVariables(TranslateLegacyTokens(environmentPath));

                // Exports from 2.8.7 and earlier turned the kernel ("System") into
                // "<exe folder>\System". No such file exists; restore the kernel name.
                if (IsKernelProgram(Path.GetFileName(expanded)) && !File.Exists(expanded) && !Directory.Exists(expanded))
                {
                    return "System";
                }

                return expanded;
            }
            catch (Exception ex)
            {
                AppLog.Report($"[WARN] ConvertFromEnvironmentPath failed: {ex.Message}");
                return environmentPath;
            }
        }

        // Older exports used Environment.SpecialFolder member names, most of which
        // are not real environment variables; translate them so old backups import.
        private static string TranslateLegacyTokens(string path)
        {
            if (!path.Contains('%'))
            {
                return path;
            }

            return path
                .Replace("%LocalApplicationData%", "%LOCALAPPDATA%", StringComparison.OrdinalIgnoreCase)
                .Replace("%ApplicationData%", "%APPDATA%", StringComparison.OrdinalIgnoreCase)
                .Replace("%CommonApplicationData%", "%ProgramData%", StringComparison.OrdinalIgnoreCase)
                .Replace("%System%", @"%SystemRoot%\System32", StringComparison.OrdinalIgnoreCase)
                .Replace("%ProgramFilesX86%", "%ProgramFiles(x86)%", StringComparison.OrdinalIgnoreCase)
                .Replace("%Windows%", "%SystemRoot%", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// Windows Firewall's name for the kernel (PID 4). It is not a file path and must never be
        /// resolved against a folder: "System" next to the exe is a different, non-existent program.
        /// </summary>
        public static bool IsKernelProgram(string? path) =>
            string.Equals(path?.Trim(), "System", StringComparison.OrdinalIgnoreCase);

        public static string NormalizePath(string path)
        {
            if (string.IsNullOrEmpty(path))
            {
                return string.Empty;
            }

            if (IsKernelProgram(path))
            {
                return "System";
            }

            string expandedPath;
            try
            {
                expandedPath = Environment.ExpandEnvironmentVariables(path);
            }
            catch (Exception ex)
            {
                AppLog.Report($"[WARN] NormalizePath failed to expand environment variables: {ex.Message}");
                return path;
            }

            // Older exports stored "System" as "<install folder>\System"; map it back.
            if (IsLegacyMisresolvedSystemPath(expandedPath))
            {
                return SystemProgramName;
            }

            if (File.Exists(expandedPath))
            {
                try
                {
                    string? dir = Path.GetDirectoryName(expandedPath);
                    string file = Path.GetFileName(expandedPath);
                    if (dir != null)
                    {
                        string? actualPath = Directory.EnumerateFiles(dir, file).FirstOrDefault();
                        if (!string.IsNullOrEmpty(actualPath))
                        {
                            return actualPath;
                        }
                    }
                }
                catch (Exception ex)
                {
                    AppLog.Report($"[WARN] NormalizePath failed to resolve actual file casing: {ex.Message}");
                }
            }

            try
            {
                if (Path.IsPathRooted(expandedPath))
                {
                    return Path.GetFullPath(expandedPath);
                }

                string basePath = AppContext.BaseDirectory;
                return Path.GetFullPath(Path.Combine(basePath, expandedPath));
            }
            catch (Exception ex)
            {
                AppLog.Report($"[WARN] NormalizePath failed to get full path: {ex.Message}");
                return path;
            }
        }

        private static bool IsLegacyMisresolvedSystemPath(string expandedPath)
        {
            try
            {
                if (!Path.IsPathRooted(expandedPath) ||
                    !string.Equals(Path.GetFileName(expandedPath), SystemProgramName, StringComparison.OrdinalIgnoreCase) ||
                    File.Exists(expandedPath))
                {
                    return false;
                }

                string misresolved = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, SystemProgramName));
                return string.Equals(Path.GetFullPath(expandedPath), misresolved, StringComparison.OrdinalIgnoreCase);
            }
            catch (Exception)
            {
                return false;
            }
        }

        public static string ConvertDevicePathToDrivePath(string devicePath)
        {
            if (string.IsNullOrEmpty(devicePath))
            {
                return devicePath;
            }

            if (devicePath.Length > 1 && devicePath[1] == ':' && char.IsLetter(devicePath[0]))
            {
                return devicePath;
            }

            var matchingDevice = _deviceMap.Keys.FirstOrDefault(d => devicePath.StartsWith(d, StringComparison.OrdinalIgnoreCase));

            if (matchingDevice != null)
            {
                string relativePath = devicePath.Substring(matchingDevice.Length);
                if (relativePath.StartsWith('\\') && _deviceMap[matchingDevice].EndsWith('\\'))
                {
                    relativePath = relativePath.TrimStart('\\');
                }
                else if (!relativePath.StartsWith('\\') && !_deviceMap[matchingDevice].EndsWith('\\'))
                {
                    relativePath = "\\" + relativePath;
                }

                return _deviceMap[matchingDevice] + relativePath;
            }

            return devicePath;
        }

        [DllImport("kernel32.dll", EntryPoint = "QueryDosDeviceW", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint QueryDosDevice(string lpDeviceName, StringBuilder lpTargetPath, int ucchMax);
    }
}
