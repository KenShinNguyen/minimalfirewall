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

        public static SecureInstallResult Install(
            string currentExePath,
            string currentConfigRoot,
            bool startWithWindows)
            => Install(
                currentExePath,
                currentConfigRoot,
                InstallDirectory,
                ConfigPathManager.GetProtectedDataDirectory(),
                startWithWindows,
                path => SecureLocationInspector.CheckExecutable(path),
                directory => SecureLocationInspector.CheckDataDirectory(directory, ConfigPathManager.TrustFileNames),
                SecureDirectory.TryCreateAdminOnly,
                exePath => new StartupService(exePath).SetStartup(true));

        internal static SecureInstallResult Install(
            string currentExePath,
            string currentConfigRoot,
            string installDirectory,
            string dataDirectory,
            bool startWithWindows,
            Func<string, LocationSecurityResult> checkExecutable,
            Func<string, LocationSecurityResult> checkDataDirectory,
            Func<string, bool> createAdminOnlyDirectory,
            Func<string, bool> enableStartup)
        {
            try
            {
                // 1. Executable. Program Files is admin-only, and a new folder inherits that.
                Directory.CreateDirectory(installDirectory);
                string targetExe = Path.Combine(installDirectory, Path.GetFileName(currentExePath));
                if (!PathsEqual(currentExePath, targetExe))
                {
                    string staging = targetExe + ".new";
                    File.Copy(currentExePath, staging, overwrite: true);
                    File.Move(staging, targetExe, overwrite: true);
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
                    "\n\nWildcard rules and trusted publishers were copied as they were. If other programs could have changed them, review them in the installed copy.";

                return new SecureInstallResult(true, targetExe, message);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or ArgumentException or NotSupportedException)
            {
                return new SecureInstallResult(false, null, $"Installation failed: {ex.Message}");
            }
        }

        private static bool PathsEqual(string left, string right) =>
            string.Equals(
                Path.TrimEndingDirectorySeparator(Path.GetFullPath(left)),
                Path.TrimEndingDirectorySeparator(Path.GetFullPath(right)),
                StringComparison.OrdinalIgnoreCase);
    }
}
