using System.Collections.Concurrent;

namespace MinimalFirewall
{
    /// <summary>
    /// Decides whether a firewall rule that appeared outside Minimal Firewall belongs to Windows.
    /// Windows rules are kept as they are; other new rules are disabled until the user reviews them.
    ///
    /// Earlier versions trusted a rule when its group or name merely started with '@', when its
    /// publisher contained "Microsoft", or when its program lay anywhere under C:\Windows
    /// (C:\Windows\Temp included). Any installer could meet one of those. Now a rule only counts
    /// as Windows' own when:
    /// - its program is the kernel ("System"), or a file in a folder only administrators can
    ///   change that is either inside the Windows folder or signed by Microsoft; or
    /// - it has no program and its name or group is a resource string of a module in such a
    ///   folder (how Windows labels its built-in rules), or of a Microsoft app package.
    /// </summary>
    internal static class WindowsRuleClassifier
    {
        // Signer names Windows components carry. "Microsoft Windows Hardware Compatibility
        // Publisher" is left out on purpose: Microsoft signs third-party drivers with it.
        private static readonly HashSet<string> MicrosoftPublishers = new(StringComparer.OrdinalIgnoreCase)
        {
            "Microsoft Corporation",
            "Microsoft Windows",
            "Microsoft Windows Publisher",
        };

        private static readonly string[] MicrosoftPackagePrefixes =
        [
            "Microsoft.",
            "MicrosoftWindows.",
            "MicrosoftCorporationII.",
            "Windows.",
        ];

        private static readonly ConcurrentDictionary<string, bool> ProtectedFileCache = new(StringComparer.OrdinalIgnoreCase);

        public static bool IsWindowsRule(FirewallRuleChange change) =>
            IsWindowsRule(change.Name, change.Grouping, change.ApplicationName, change.Publisher, IsProtectedSystemFile);

        internal static bool IsWindowsRule(
            string? name,
            string? grouping,
            string? applicationName,
            string? publisher,
            Func<string, bool> isProtectedFile)
        {
            string program = applicationName?.Trim() ?? string.Empty;
            if (program.Equals("System", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (program.Length > 0 && program != "*")
            {
                string expanded = Environment.ExpandEnvironmentVariables(program);
                if (!Path.IsPathFullyQualified(expanded))
                {
                    return false;
                }

                // Inside the Windows folder the location alone is enough (the signature check can
                // fail offline); elsewhere the file must also be signed by Microsoft.
                return (IsUnderWindowsDirectory(expanded) || IsMicrosoftPublisher(publisher)) &&
                       isProtectedFile(expanded);
            }

            return IsSystemResourceReference(grouping, isProtectedFile) ||
                   IsSystemResourceReference(name, isProtectedFile) ||
                   IsMicrosoftPackageReference(grouping) ||
                   IsMicrosoftPackageReference(name);
        }

        internal static bool IsUnderWindowsDirectory(string fullPath)
        {
            string windows = Path.TrimEndingDirectorySeparator(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
            string normalized;
            try
            {
                normalized = Path.GetFullPath(fullPath);
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                return false;
            }

            return windows.Length > 0 &&
                   normalized.StartsWith(windows + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
        }

        internal static bool IsMicrosoftPublisher(string? publisher) =>
            !string.IsNullOrWhiteSpace(publisher) && MicrosoftPublishers.Contains(publisher.Trim());

        /// <summary>"@FirewallAPI.dll,-28502" or "@%SystemRoot%\system32\wlansvc.dll,-37378".</summary>
        internal static bool IsSystemResourceReference(string? value, Func<string, bool> isProtectedFile)
        {
            if (string.IsNullOrWhiteSpace(value) || !value.StartsWith('@') || value.StartsWith("@{", StringComparison.Ordinal))
            {
                return false;
            }

            int separator = value.LastIndexOf(",-", StringComparison.Ordinal);
            if (separator <= 1 || !int.TryParse(value[(separator + 2)..], out _))
            {
                return false;
            }

            string module = Environment.ExpandEnvironmentVariables(value[1..separator].Trim());
            if (module.Length == 0 || module.IndexOfAny(Path.GetInvalidPathChars()) >= 0)
            {
                return false;
            }

            // A bare module name is loaded from System32.
            if (!Path.IsPathFullyQualified(module))
            {
                if (module.Contains('\\') || module.Contains('/'))
                {
                    return false;
                }

                module = Path.Combine(Environment.SystemDirectory, module);
            }

            return isProtectedFile(module);
        }

        /// <summary>"@{Microsoft.WindowsStore_8wekyb3d8bbwe?ms-resource://...}" names a packaged app.</summary>
        internal static bool IsMicrosoftPackageReference(string? value)
        {
            if (string.IsNullOrWhiteSpace(value) || !value.StartsWith("@{", StringComparison.Ordinal))
            {
                return false;
            }

            string package = value[2..];
            return MicrosoftPackagePrefixes.Any(prefix => package.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));
        }

        private static bool IsProtectedSystemFile(string path) =>
            ProtectedFileCache.GetOrAdd(path, static candidate =>
                File.Exists(candidate) && SecureLocationInspector.CheckExecutable(candidate).IsSecure);
    }
}
