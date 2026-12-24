using System.Diagnostics;
using System.IO;

namespace MinimalFirewall
{
    /// <summary>
    /// The ProgramData folder holds settings, but they are not used because other programs can
    /// change them. <paramref name="ActiveRoot"/> is the folder used instead.
    /// </summary>
    internal sealed record IgnoredProtectedData(
        string Directory,
        string Problem,
        string ActiveRoot,
        bool ActiveRootIsExeDirectory);

    internal static class ConfigPathManager
    {
        private static readonly string _exeDirectory = Path.GetDirectoryName(Environment.ProcessPath)!;

        private static readonly string _standardAppDataDirectory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "MinimalFirewall");

        // Written by "Install to Program Files": only SYSTEM and Administrators can change it.
        private static readonly string _protectedDataDirectory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "MinimalFirewall");

        /// <summary>
        /// Files whose content decides what gets allowed. A protected configuration folder only
        /// counts as protected when none of these can be changed by a standard user either.
        /// </summary>
        internal static readonly IReadOnlyList<string> TrustFileNames =
        [
            "settings.json",
            "wildcard_rules.json",
            "trusted_publishers.json",
            "temporary_rules.json",
        ];

        /// <summary>State files carried over when the configuration moves to the protected folder.</summary>
        internal static readonly IReadOnlyList<string> StateFileNames =
        [
            "settings.json",
            "wildcard_rules.json",
            "trusted_publishers.json",
            "temporary_rules.json",
            "foreign_rules_baseline.json",
            "known_state.json",
            "changelog.json",
            "uwp_apps.json",
            "rule_timestamps.json",
            "wfp-audit-state.json",
        ];

        // read/write settings logic
        private static readonly string _activeRootDirectory = DetermineActivePath();

        // Determined together with the folder above, before this run saves any settings of its own.
        private static readonly IgnoredProtectedData? _ignoredProtectedData = FindIgnoredProtectedData(
            _activeRootDirectory,
            _exeDirectory,
            _protectedDataDirectory,
            SecureInstallService.InstallDirectory,
            File.Exists,
            directory => SecureLocationInspector.CheckDataDirectory(directory, TrustFileNames));

        private static string DetermineActivePath() =>
            ChooseActiveRoot(
                _exeDirectory,
                _protectedDataDirectory,
                _standardAppDataDirectory,
                File.Exists,
                directory => SecureLocationInspector.CheckDataDirectory(directory, TrustFileNames).IsSecure);

        /// <summary>
        /// Picks the configuration folder:
        /// 1. settings.json next to the executable: portable mode, as before;
        /// 2. the protected ProgramData folder, when it holds settings.json and no standard user can change it;
        /// 3. settings.json in %LocalAppData%: installed mode of older versions;
        /// 4. otherwise the executable's folder.
        /// </summary>
        internal static string ChooseActiveRoot(
            string exeDirectory,
            string protectedDataDirectory,
            string standardAppDataDirectory,
            Func<string, bool> fileExists,
            Func<string, bool> isProtected)
        {
            if (fileExists(Path.Combine(exeDirectory, "settings.json")))
            {
                return exeDirectory;
            }

            if (fileExists(Path.Combine(protectedDataDirectory, "settings.json")) && isProtected(protectedDataDirectory))
            {
                return protectedDataDirectory;
            }

            if (fileExists(Path.Combine(standardAppDataDirectory, "settings.json")))
            {
                return standardAppDataDirectory;
            }

            return exeDirectory;
        }

        /// <summary>
        /// Tells whether <see cref="ChooseActiveRoot"/> passed over settings in the ProgramData
        /// folder because that folder is no longer protected. Null when there is nothing to report,
        /// including for a portable copy, which never uses that folder.
        ///
        /// The installed copy is reported even with settings.json next to it: the first start after
        /// the folder lost its protection saves one there, and later starts would otherwise look
        /// like portable mode and stay silent.
        /// </summary>
        internal static IgnoredProtectedData? FindIgnoredProtectedData(
            string activeRoot,
            string exeDirectory,
            string protectedDataDirectory,
            string installDirectory,
            Func<string, bool> fileExists,
            Func<string, LocationSecurityResult> checkProtected)
        {
            if (PathsEqual(activeRoot, protectedDataDirectory) ||
                !fileExists(Path.Combine(protectedDataDirectory, "settings.json")))
            {
                return null;
            }

            if (fileExists(Path.Combine(exeDirectory, "settings.json")) && !PathsEqual(exeDirectory, installDirectory))
            {
                return null;
            }

            var check = checkProtected(protectedDataDirectory);
            return check.IsSecure
                ? null
                : new IgnoredProtectedData(
                    protectedDataDirectory,
                    check.Problem ?? "Its permissions could not be verified.",
                    activeRoot,
                    PathsEqual(activeRoot, exeDirectory));
        }

        internal static bool PathsEqual(string left, string right) =>
            string.Equals(
                Path.TrimEndingDirectorySeparator(left),
                Path.TrimEndingDirectorySeparator(right),
                StringComparison.OrdinalIgnoreCase);

        private static readonly List<string> _managedConfigFiles =
        [
            "wildcard_rules.json",
            "foreign_rules_baseline.json",
            "temporary_rules.json",
            "debug_log.txt",
            "changelog.json",
            "uwp_apps.json",
            "trusted_publishers.json",
            "rule_timestamps.json"
        ];

        public static void EnsureStorageDirectoryExists()
        {
            try
            {
                if (!Directory.Exists(_activeRootDirectory))
                {
                    Directory.CreateDirectory(_activeRootDirectory);
                }
            }
            catch (Exception ex)
            {
                AppLog.Report($"[ERROR] Could not create storage directory: {ex.Message}");
            }
        }

        public static string GetConfigPath(string fileName)
        {
            return Path.Combine(_activeRootDirectory, fileName);
        }

        public static string GetSettingsPath()
        {
            return Path.Combine(_activeRootDirectory, "settings.json");
        }

        public static string GetExeDirectory() => _exeDirectory;
        public static string GetStandardAppDataDirectory() => _standardAppDataDirectory;
        public static string GetProtectedDataDirectory() => _protectedDataDirectory;
        public static string GetActiveRootDirectory() => _activeRootDirectory;

        /// <summary>Settings in the ProgramData folder that this run does not use, or null.</summary>
        public static IgnoredProtectedData? GetIgnoredProtectedData() => _ignoredProtectedData;

        public static bool IsPortableMode() => string.Equals(_activeRootDirectory, _exeDirectory, StringComparison.OrdinalIgnoreCase);

        public static List<string> GetManagedConfigFileNames() => _managedConfigFiles;
    }
}