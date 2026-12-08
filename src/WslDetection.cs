using Microsoft.Win32;

namespace MinimalFirewall
{
    /// <summary>
    /// Decides the starting value of <see cref="AppSettings.EnableWslSupport"/> for settings that
    /// have none yet (new installs and settings written by older versions).
    /// </summary>
    internal static class WslDetection
    {
        private const string LxssKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Lxss";

        /// <summary>
        /// Resolves the setting once: a stored choice is kept (returns false), otherwise WSL
        /// support starts on only when <paramref name="hasRegisteredDistributions"/> reports
        /// installed WSL distributions (returns true; the caller stores <paramref name="resolved"/>).
        /// </summary>
        internal static bool TryResolveInitialValue(bool? stored, Func<bool> hasRegisteredDistributions, out bool resolved)
        {
            ArgumentNullException.ThrowIfNull(hasRegisteredDistributions);

            if (stored.HasValue)
            {
                resolved = stored.Value;
                return false;
            }

            try
            {
                resolved = hasRegisteredDistributions();
            }
            catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
            {
                resolved = false;
            }

            return true;
        }

        /// <summary>
        /// WSL keeps one subkey per registered distribution under HKCU\...\Lxss. The app runs
        /// elevated as the signed-in user, so HKCU is that user's hive.
        /// </summary>
        internal static bool HasRegisteredDistributions()
        {
            using var key = Registry.CurrentUser.OpenSubKey(LxssKeyPath, writable: false);
            return key != null && key.SubKeyCount > 0;
        }
    }
}
