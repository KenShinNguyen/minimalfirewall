using System.Security.AccessControl;

namespace MinimalFirewall
{
    /// <summary>
    /// Keeps the "open settings folder" button from leading into File Explorer's "Click Continue to
    /// permanently get access" prompt. Explorer runs without elevation, so it cannot list a folder
    /// only administrators can read. Continue then gives the signed-in account full control of the
    /// folder and everything in it, after which <see cref="SecureLocationInspector"/> rightly
    /// rejects the folder and the settings in it are no longer used.
    ///
    /// The folder is not made readable for Users to avoid this: the wildcard rules in it tell any
    /// program which folders are allowed automatically.
    /// </summary>
    internal static class SettingsFolderAccess
    {
        private const FileSystemRights GenericAll = (FileSystemRights)0x10000000;
        private const FileSystemRights GenericRead = unchecked((FileSystemRights)0x80000000);

        private const FileSystemRights ListRights = FileSystemRights.ListDirectory | GenericRead | GenericAll;

        /// <summary>
        /// False for the protected data folder, and for any other folder whose permissions let only
        /// administrators list it (for example a portable copy in a locked-down folder).
        /// </summary>
        public static bool CanOpenInExplorer(string folder, string protectedDataDirectory, IPathSecurityReader? reader = null)
        {
            if (ConfigPathManager.PathsEqual(folder, protectedDataDirectory))
            {
                return false;
            }

            var info = (reader ?? WindowsPathSecurityReader.Instance).Read(folder);

            // Missing, or on a file system without permissions: nothing for Explorer to change.
            return info == null || info.Entries.Any(entry =>
                entry.Type == AccessControlType.Allow &&
                !entry.InheritOnly &&
                (entry.Rights & ListRights) != 0 &&
                !SecureLocationInspector.IsTrustedPrincipal(entry.Identity));
        }

        public static string DescribeProtectedFolder(string folder) =>
            "Your settings and rules are stored in\n" + folder + "\n\n" +
            "Only administrators can open this folder, so other programs cannot add their own trust rules " +
            "or see which folders are allowed automatically. File Explorer runs without administrator rights and is not opened here.\n\n" +
            "If File Explorer ever offers to \"permanently get access\" to this folder, choose Cancel. " +
            "Continue removes the protection, and Minimal Firewall then stops using the settings in it.\n\n" +
            "To look at the files, use a Command Prompt or Terminal started as administrator.\n\n" +
            "Copy the folder path to the clipboard?";

        /// <summary>Shown at startup when the settings in the ProgramData folder are not used.</summary>
        public static string DescribeIgnoredData(IgnoredProtectedData ignored)
        {
            // Settings saved next to the executable win over the ProgramData folder on the next
            // start, so repairing the permissions alone would not bring the old settings back.
            string moveAway = ignored.ActiveRootIsExeDirectory
                ? $"4. Move settings.json out of {ignored.ActiveRoot}, or it will be used again.\n5. Start Minimal Firewall.\n\n"
                : "4. Start Minimal Firewall.\n\n";

            return
                "Your settings and wildcard rules in\n" + ignored.Directory + "\nare NOT being used, because other programs can change them:\n" +
                ignored.Problem + "\n\n" +
                "Nothing in that folder was deleted. Minimal Firewall now uses\n" + ignored.ActiveRoot + "\n\n" +
                "This usually happens after choosing Continue when File Explorer offered permanent access to the folder.\n\n" +
                "To use those settings again:\n" +
                "1. Exit Minimal Firewall.\n" +
                "2. Check wildcard_rules.json and trusted_publishers.json in the folder: other programs may have added entries. " +
                "If you did not create the folder with \"Install to Program Files\", do not trust it.\n" +
                "3. In the folder's advanced security settings, make Administrators the owner and remove every account except SYSTEM and Administrators, " +
                "also from the files in it.\n" +
                moveAway +
                "To keep the current settings instead, rename or delete that folder; this message then stops.";
        }

        /// <summary>Shorter form for the settings tab.</summary>
        public static string SummarizeIgnoredData(IgnoredProtectedData ignored) =>
            "\u26A0 The settings and wildcard rules in " + ignored.Directory + " are not being used, because other programs can change them:\n" +
            ignored.Problem + "\n" +
            "Minimal Firewall now uses " + ignored.ActiveRoot + ". The message shown at startup explains how to restore them.";
    }
}
