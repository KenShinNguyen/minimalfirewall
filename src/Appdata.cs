using System.Diagnostics;
using System.IO;

namespace MinimalFirewall
{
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
                Debug.WriteLine($"[ERROR] Could not create storage directory: {ex.Message}");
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

        public static bool IsPortableMode() => string.Equals(_activeRootDirectory, _exeDirectory, StringComparison.OrdinalIgnoreCase);

        public static List<string> GetManagedConfigFileNames() => _managedConfigFiles;
    }
}