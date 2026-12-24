namespace MinimalFirewall
{
    internal sealed record SecureInstallResult(bool Succeeded, string? InstalledExePath, string Message);

    /// <summary>
    /// "Install to Program Files": copies the executable to %ProgramFiles%\MinimalFirewall and the
    /// configuration to %ProgramData%\MinimalFirewall, a folder only SYSTEM and Administrators can
    /// change. From there no standard-user program can replace the elevated executable or add its
    /// own trust to the configuration.
    /// </summary>
    internal static class SecureInstallService
    {
        internal static string InstallDirectory =>
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "MinimalFirewall");

        /// <summary>
        /// Files whose entries make Minimal Firewall allow programs on its own. When they come from
        /// a location other programs could change, the user confirms them before they move into
        /// the protected folder (see <see cref="DescribeTrustEntries"/>).
        /// </summary>
        internal static readonly IReadOnlyList<string> AutoAllowFileNames = ["wildcard_rules.json", "trusted_publishers.json"];

        public static SecureInstallResult Install(
            string currentExePath,
            string currentConfigRoot,
            bool startWithWindows,
            bool carryOverAutoAllowEntries,
            bool setAsideUnprotectedDataDirectory)
            => Install(
                currentExePath,
                currentConfigRoot,
                InstallDirectory,
                ConfigPathManager.GetProtectedDataDirectory(),
                startWithWindows,
                path => SecureLocationInspector.CheckExecutable(path),
                directory => SecureLocationInspector.CheckDataDirectory(directory, ConfigPathManager.TrustFileNames),
                SecureDirectory.TryCreateAdminOnly,
                exePath => new StartupService(exePath).SetStartup(true),
                carryOverAutoAllowEntries,
                directory => SecureLocationInspector.CheckDirectory(directory),
                setAsideUnprotectedDataDirectory);

        /// <summary>
        /// Whether the data folder already exists but other programs can change it. Explorer causes
        /// this: "Continue" on its "You don't currently have permission" prompt gives the signed-in
        /// user permanent access. The install then needs the user's consent to set the folder aside.
        /// </summary>
        public static bool DataDirectoryNeedsSettingAside()
        {
            string directory = ConfigPathManager.GetProtectedDataDirectory();
            return Directory.Exists(directory) &&
                   !SecureLocationInspector.CheckDataDirectory(directory, ConfigPathManager.TrustFileNames).IsSecure;
        }

        /// <summary>
        /// Order matters: everything that can fail is checked and staged before anything that is
        /// already installed changes. (1) the install folder's permissions are checked; (2) the
        /// executable is copied to a staging file next to the target and its bytes and permissions
        /// verified; (3) the data folder's permissions are checked and configuration files are
        /// staged and verified the same way;
        /// (4) only then is an existing executable backed up and replaced, and the staged files
        /// moved into place. A failure in step 4 puts the previous executable back and removes the
        /// files this run added. The protected data folder itself is never deleted.
        ///
        /// With <paramref name="setAsideUnprotectedDataDirectory"/>, a data folder other programs can
        /// change is renamed and a new admin-only one takes its place. Tightening its permissions in
        /// place would not do: files planted in it before would then count as protected. The rename
        /// is undone when the install fails.
        /// </summary>
        internal static SecureInstallResult Install(
            string currentExePath,
            string currentConfigRoot,
            string installDirectory,
            string dataDirectory,
            bool startWithWindows,
            Func<string, LocationSecurityResult> checkExecutable,
            Func<string, LocationSecurityResult> checkDataDirectory,
            Func<string, bool> createAdminOnlyDirectory,
            Func<string, bool> enableStartup,
            bool carryOverAutoAllowEntries = true,
            Func<string, LocationSecurityResult>? checkInstallDirectory = null,
            bool setAsideUnprotectedDataDirectory = false)
        {
            var staged = new List<(string Staging, string Target)>();
            var committed = new List<string>();
            string? exeStaging = null;
            string? exeBackup = null;
            string? targetExe = null;
            string? dataBackup = null;
            bool exeReplaced = false;
            bool succeeded = false;
            try
            {
                // 1. Permissions. Program Files is admin-only, and a new folder inherits that. The
                // folder is checked before anything is written into it.
                Directory.CreateDirectory(installDirectory);
                var folderCheck = (checkInstallDirectory ?? checkDataDirectory)(installDirectory);
                if (!folderCheck.IsSecure)
                {
                    return new SecureInstallResult(false, null,
                        $"{installDirectory} is not protected, so nothing was installed there.\n\n{folderCheck.Problem}");
                }

                // 2. Stage and verify the executable without touching an installed copy.
                targetExe = Path.Combine(installDirectory, Path.GetFileName(currentExePath));
                bool sameExe = PathsEqual(currentExePath, targetExe);
                if (!sameExe)
                {
                    exeStaging = targetExe + ".new";
                    File.Copy(currentExePath, exeStaging, overwrite: true);
                    if (!SameContent(currentExePath, exeStaging))
                    {
                        return new SecureInstallResult(false, null,
                            "The copied executable does not match the original, so nothing was installed.");
                    }

                    var stagingCheck = checkExecutable(exeStaging);
                    if (!stagingCheck.IsSecure)
                    {
                        return new SecureInstallResult(false, null,
                            $"{installDirectory} is not protected, so the installed copy would not be safe either. Nothing was installed.\n\n{stagingCheck.Problem}");
                    }
                }

                // The data folder is checked before anything is staged in it. A folder that
                // already exists is only reused when it is protected; one created by someone else
                // may hold planted files.
                bool created = createAdminOnlyDirectory(dataDirectory);
                var dataCheck = checkDataDirectory(dataDirectory);
                if (!dataCheck.IsSecure && !created && setAsideUnprotectedDataDirectory)
                {
                    string backup = GetFreeBackupPath(dataDirectory);
                    Directory.Move(dataDirectory, backup);
                    dataBackup = backup;
                    if (PathsEqual(currentConfigRoot, dataDirectory))
                    {
                        currentConfigRoot = backup; // the settings in use moved with the folder
                    }

                    created = createAdminOnlyDirectory(dataDirectory);
                    dataCheck = checkDataDirectory(dataDirectory);
                }

                if (!dataCheck.IsSecure)
                {
                    return new SecureInstallResult(false, null,
                        $"Other programs can change {dataDirectory}, so nothing was installed and nothing in it was changed.\n\n" +
                        $"{dataCheck.Problem}\n\n" +
                        "Do not delete that folder: it may hold your rules and settings. Restrict its permissions to SYSTEM and Administrators, then try again.");
                }

                // 3. Stage and verify the configuration. Never overwrite a protected configuration
                // with one other programs could have edited.
                bool hasProtectedSettings = File.Exists(Path.Combine(dataDirectory, "settings.json"));
                if (!hasProtectedSettings && !PathsEqual(currentConfigRoot, dataDirectory))
                {
                    foreach (string name in ConfigPathManager.StateFileNames)
                    {
                        if (!carryOverAutoAllowEntries && AutoAllowFileNames.Contains(name, StringComparer.OrdinalIgnoreCase))
                        {
                            continue;
                        }

                        string source = Path.Combine(currentConfigRoot, name);
                        string target = Path.Combine(dataDirectory, name);
                        if (!File.Exists(source) || File.Exists(target))
                        {
                            continue; // existing files in the protected folder are kept
                        }

                        // A new file inherits the admin-only permissions of the folder.
                        string staging = target + ".installing";
                        staged.Add((staging, target));
                        File.Copy(source, staging, overwrite: true);
                        if (!SameContent(source, staging))
                        {
                            return new SecureInstallResult(false, null,
                                $"The copy of {name} does not match the original, so nothing was installed.");
                        }
                    }
                }

                bool writeEmptySettings = !File.Exists(Path.Combine(dataDirectory, "settings.json")) &&
                                          !staged.Any(file => string.Equals(Path.GetFileName(file.Target), "settings.json", StringComparison.OrdinalIgnoreCase));
                if (writeEmptySettings)
                {
                    // An empty settings file still marks the protected folder as the one to use.
                    string target = Path.Combine(dataDirectory, "settings.json");
                    string staging = target + ".installing";
                    staged.Add((staging, target));
                    File.WriteAllText(staging, "{}");
                }

                // 4. Commit. Back up an installed executable, then swap in the verified copy.
                if (exeStaging != null)
                {
                    if (File.Exists(targetExe))
                    {
                        exeBackup = targetExe + ".bak";
                        File.Replace(exeStaging, targetExe, exeBackup, ignoreMetadataErrors: true);
                    }
                    else
                    {
                        File.Move(exeStaging, targetExe);
                    }

                    exeStaging = null;
                    exeReplaced = true;
                }

                var exeCheck = checkExecutable(targetExe);
                if (!exeCheck.IsSecure)
                {
                    return new SecureInstallResult(false, null,
                        $"{installDirectory} is not protected, so the installed copy would not be safe either.\n\n{exeCheck.Problem}");
                }

                foreach (var (staging, target) in staged)
                {
                    File.Move(staging, target, overwrite: false);
                    committed.Add(target);
                }

                staged.Clear();
                succeeded = true;
                int copied = committed.Count - (writeEmptySettings ? 1 : 0);

                // 5. Start with Windows now points to the protected copy.
                bool startupMoved = !startWithWindows || enableStartup(targetExe);

                string message =
                    $"Minimal Firewall was installed to:\n{targetExe}\n\n" +
                    (hasProtectedSettings
                        ? $"The existing protected settings in {dataDirectory} were kept."
                        : created || copied > 0
                            ? $"Settings and rules were copied to {dataDirectory} ({copied} file(s))."
                            : $"Settings will be stored in {dataDirectory}.") +
                    (dataBackup != null
                        ? $"\nThe previous folder, which other programs could change, was kept as {dataBackup}."
                        : string.Empty) +
                    (startWithWindows
                        ? startupMoved
                            ? "\n\"Start with Windows\" now starts the installed copy."
                            : "\n\"Start with Windows\" could not be moved to the installed copy; turn it on again from the installed copy."
                        : string.Empty) +
                    (carryOverAutoAllowEntries || hasProtectedSettings
                        ? string.Empty
                        : "\n\nWildcard rules and trusted publishers were not carried over; add the ones you need again in the installed copy.");

                return new SecureInstallResult(true, targetExe, message);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or ArgumentException or NotSupportedException)
            {
                return new SecureInstallResult(false, null,
                    $"Installation failed: {ex.Message}\n\nAny previously installed copy was kept or restored.");
            }
            finally
            {
                if (exeStaging != null)
                {
                    TryDelete(exeStaging);
                }

                foreach (var (staging, _) in staged)
                {
                    TryDelete(staging);
                }

                if (!succeeded)
                {
                    // Only files this run added are removed; the folder and older files stay.
                    foreach (string target in committed)
                    {
                        TryDelete(target);
                    }

                    if (exeReplaced && targetExe != null)
                    {
                        RestoreExecutable(targetExe, exeBackup);
                    }

                    if (dataBackup != null)
                    {
                        RestoreDataDirectory(dataDirectory, dataBackup);
                    }
                }
                else if (exeBackup != null)
                {
                    TryDelete(exeBackup);
                }
            }
        }

        private static string GetFreeBackupPath(string directory)
        {
            string baseName = $"{Path.TrimEndingDirectorySeparator(directory)}.old-{DateTime.Now:yyyyMMdd-HHmmss}";
            string candidate = baseName;
            for (int i = 2; Path.Exists(candidate); i++)
            {
                candidate = $"{baseName}-{i}";
            }

            return candidate;
        }

        private static void RestoreDataDirectory(string directory, string backup)
        {
            try
            {
                if (Directory.Exists(directory))
                {
                    Directory.Delete(directory); // only when empty: this run's files are gone by now
                }

                Directory.Move(backup, directory);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                AppLog.Report($"[WARN] Could not move {backup} back to {directory}: {ex.Message}");
            }
        }

        private static void RestoreExecutable(string targetExe, string? backup)
        {
            try
            {
                if (backup != null && File.Exists(backup))
                {
                    File.Move(backup, targetExe, overwrite: true);
                }
                else
                {
                    File.Delete(targetExe); // there was no installed copy before this run
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                AppLog.Report($"[WARN] Could not restore the previous executable {targetExe}: {ex.Message}");
            }
        }

        private static bool SameContent(string left, string right)
        {
            var leftInfo = new FileInfo(left);
            var rightInfo = new FileInfo(right);
            if (leftInfo.Length != rightInfo.Length)
            {
                return false;
            }

            using var leftStream = File.OpenRead(left);
            using var rightStream = File.OpenRead(right);
            return System.Security.Cryptography.SHA256.HashData(leftStream)
                .AsSpan()
                .SequenceEqual(System.Security.Cryptography.SHA256.HashData(rightStream));
        }

        private static void TryDelete(string path)
        {
            try
            {
                File.Delete(path);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                AppLog.Report($"[WARN] Could not remove the install staging file {path}: {ex.Message}");
            }
        }

        /// <summary>
        /// One line per entry that makes Minimal Firewall allow programs on its own: wildcard
        /// folders and trusted publishers. Shown to the user before these move into the protected
        /// folder, because other programs may have added entries while they lived elsewhere.
        /// </summary>
        public static IReadOnlyList<string> DescribeTrustEntries(string configRoot)
        {
            var lines = new List<string>();

            string wildcards = Path.Combine(configRoot, "wildcard_rules.json");
            if (File.Exists(wildcards))
            {
                try
                {
                    using var document = System.Text.Json.JsonDocument.Parse(File.ReadAllText(wildcards));
                    if (document.RootElement.ValueKind == System.Text.Json.JsonValueKind.Array)
                    {
                        foreach (var rule in document.RootElement.EnumerateArray())
                        {
                            string folder = ReadString(rule, "FolderPath");
                            string exe = ReadString(rule, "ExeName");
                            string action = ReadString(rule, "Action");
                            lines.Add($"Wildcard ({(action.Length > 0 ? action : "?")}): " +
                                      (exe.Length > 0 ? Path.Combine(folder, exe) : Path.Combine(folder, "*")));
                        }
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
                {
                    lines.Add("wildcard_rules.json (could not be read)");
                }
            }

            string publishers = Path.Combine(configRoot, "trusted_publishers.json");
            if (File.Exists(publishers))
            {
                try
                {
                    using var document = System.Text.Json.JsonDocument.Parse(File.ReadAllText(publishers));
                    if (document.RootElement.ValueKind == System.Text.Json.JsonValueKind.Object &&
                        document.RootElement.TryGetProperty("Certificates", out var certificates) &&
                        certificates.ValueKind == System.Text.Json.JsonValueKind.Array)
                    {
                        foreach (var certificate in certificates.EnumerateArray())
                        {
                            lines.Add($"Trusted publisher: {ReadString(certificate, "DisplayName")}");
                        }
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
                {
                    lines.Add("trusted_publishers.json (could not be read)");
                }
            }

            return lines;
        }

        private static string ReadString(System.Text.Json.JsonElement element, string property) =>
            element.ValueKind == System.Text.Json.JsonValueKind.Object &&
            element.TryGetProperty(property, out var value) &&
            value.ValueKind == System.Text.Json.JsonValueKind.String
                ? value.GetString() ?? string.Empty
                : string.Empty;

        private static bool PathsEqual(string left, string right) =>
            string.Equals(
                Path.TrimEndingDirectorySeparator(Path.GetFullPath(left)),
                Path.TrimEndingDirectorySeparator(Path.GetFullPath(right)),
                StringComparison.OrdinalIgnoreCase);
    }
}
