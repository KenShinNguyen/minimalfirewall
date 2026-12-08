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
            bool carryOverAutoAllowEntries)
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
                directory => SecureLocationInspector.CheckDirectory(directory));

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
            Func<string, LocationSecurityResult>? checkInstallDirectory = null)
        {
            string? staging = null;
            try
            {
                // 1. Executable. Program Files is admin-only, and a new folder inherits that. The
                // folder is checked before anything is written into it, and the exe afterwards.
                Directory.CreateDirectory(installDirectory);
                var folderCheck = (checkInstallDirectory ?? checkDataDirectory)(installDirectory);
                if (!folderCheck.IsSecure)
                {
                    return new SecureInstallResult(false, null,
                        $"{installDirectory} is not protected, so nothing was installed there.\n\n{folderCheck.Problem}");
                }

                string targetExe = Path.Combine(installDirectory, Path.GetFileName(currentExePath));
                if (!PathsEqual(currentExePath, targetExe))
                {
                    staging = targetExe + ".new";
                    File.Copy(currentExePath, staging, overwrite: true);
                    File.Move(staging, targetExe, overwrite: true);
                    staging = null;
                }

                var exeCheck = checkExecutable(targetExe);
                if (!exeCheck.IsSecure)
                {
                    return new SecureInstallResult(false, null,
                        $"{installDirectory} is not protected, so the installed copy would not be safe either.\n\n{exeCheck.Problem}");
                }

                // 2. Configuration. A folder that already exists is only reused when it is protected;
                // one created by someone else may hold planted files.
                bool created = createAdminOnlyDirectory(dataDirectory);
                var dataCheck = checkDataDirectory(dataDirectory);
                if (!dataCheck.IsSecure)
                {
                    return new SecureInstallResult(false, null,
                        $"{dataDirectory} already exists and other programs can change it. Delete that folder and try again.\n\n{dataCheck.Problem}");
                }

                // Never overwrite a protected configuration with one other programs could have edited.
                int copied = 0;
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
                        if (File.Exists(source))
                        {
                            // A new file inherits the admin-only permissions of the folder.
                            File.Copy(source, Path.Combine(dataDirectory, name), overwrite: false);
                            copied++;
                        }
                    }
                }

                if (!File.Exists(Path.Combine(dataDirectory, "settings.json")))
                {
                    // An empty settings file still marks the protected folder as the one to use.
                    File.WriteAllText(Path.Combine(dataDirectory, "settings.json"), "{}");
                }

                // 3. Start with Windows now points to the protected copy.
                bool startupMoved = !startWithWindows || enableStartup(targetExe);

                string message =
                    $"Minimal Firewall was installed to:\n{targetExe}\n\n" +
                    (hasProtectedSettings
                        ? $"The existing protected settings in {dataDirectory} were kept."
                        : created || copied > 0
                            ? $"Settings and rules were copied to {dataDirectory} ({copied} file(s))."
                            : $"Settings will be stored in {dataDirectory}.") +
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
                return new SecureInstallResult(false, null, $"Installation failed: {ex.Message}");
            }
            finally
            {
                if (staging != null)
                {
                    TryDelete(staging);
                }
            }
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
