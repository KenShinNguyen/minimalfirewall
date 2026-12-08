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
    /// - its program is the kernel ("System") and the rule blocks, stays on local addresses or
    ///   carries a built-in resource label; or its program is a file in a folder only administrators can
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

        // ACLs can change; re-check a file after this long.
        internal static readonly TimeSpan ProtectedFileCacheLifetime = TimeSpan.FromMinutes(10);

        private static readonly ConcurrentDictionary<string, (bool IsProtected, DateTime CheckedUtc)> ProtectedFileCache = new(StringComparer.OrdinalIgnoreCase);

        public static bool IsWindowsRule(FirewallRuleChange change) =>
            IsWindowsRule(change.Name, change.Grouping, change.ApplicationName, change.Publisher, IsProtectedSystemFile,
                change.Status, change.RemoteAddresses);

        internal static bool IsWindowsRule(
            string? name,
            string? grouping,
            string? applicationName,
            string? publisher,
            Func<string, bool> isProtectedFile,
            string? action = null,
            string? remoteAddresses = null)
        {
            string program = applicationName?.Trim() ?? string.Empty;
            if (program.Equals("System", StringComparison.OrdinalIgnoreCase))
            {
                // Anyone can name the kernel as a rule's program. A kernel rule only counts as
                // Windows' own when it cannot open much: it blocks, it reaches only local
                // addresses, or it carries the resource label Windows gives its built-in rules.
                return string.Equals(action?.Trim(), "Block", StringComparison.OrdinalIgnoreCase) ||
                       IsLocalOnlyScope(remoteAddresses) ||
                       IsSystemResourceReference(grouping, isProtectedFile) ||
                       IsSystemResourceReference(name, isProtectedFile);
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

        private static bool IsProtectedSystemFile(string path)
        {
            DateTime now = DateTime.UtcNow;
            if (ProtectedFileCache.TryGetValue(path, out var cached) && now - cached.CheckedUtc < ProtectedFileCacheLifetime)
            {
                return cached.IsProtected;
            }

            bool isProtected = File.Exists(path) && SecureLocationInspector.CheckExecutable(path).IsSecure;
            ProtectedFileCache[path] = (isProtected, now);
            return isProtected;
        }

        private static readonly string[] LocalScopeKeywords =
            ["localsubnet", "dns", "dhcp", "wins", "defaultgateway"];

        // Private, CGNAT, loopback, link-local and multicast blocks (start, end).
        private static readonly (System.Net.IPAddress Start, System.Net.IPAddress End)[] LocalBlocks =
        [
            (System.Net.IPAddress.Parse("10.0.0.0"), System.Net.IPAddress.Parse("10.255.255.255")),
            (System.Net.IPAddress.Parse("100.64.0.0"), System.Net.IPAddress.Parse("100.127.255.255")),
            (System.Net.IPAddress.Parse("127.0.0.0"), System.Net.IPAddress.Parse("127.255.255.255")),
            (System.Net.IPAddress.Parse("169.254.0.0"), System.Net.IPAddress.Parse("169.254.255.255")),
            (System.Net.IPAddress.Parse("172.16.0.0"), System.Net.IPAddress.Parse("172.31.255.255")),
            (System.Net.IPAddress.Parse("192.168.0.0"), System.Net.IPAddress.Parse("192.168.255.255")),
            (System.Net.IPAddress.Parse("224.0.0.0"), System.Net.IPAddress.Parse("239.255.255.255")),
            (System.Net.IPAddress.Parse("255.255.255.255"), System.Net.IPAddress.Parse("255.255.255.255")),
            (System.Net.IPAddress.Parse("::1"), System.Net.IPAddress.Parse("::1")),
            (System.Net.IPAddress.Parse("fc00::"), System.Net.IPAddress.Parse("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")),
            (System.Net.IPAddress.Parse("fe80::"), System.Net.IPAddress.Parse("febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff")),
            (System.Net.IPAddress.Parse("ff00::"), System.Net.IPAddress.Parse("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")),
        ];

        /// <summary>
        /// True when every remote address of a rule is a local-network keyword or lies inside one
        /// private/link-local/multicast block. "Any" (empty or "*") is not local.
        /// </summary>
        internal static bool IsLocalOnlyScope(string? remoteAddresses)
        {
            if (SystemFirewallRuleMapper.IsAnyAddress(remoteAddresses))
            {
                return false;
            }

            foreach (string raw in remoteAddresses!.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (LocalScopeKeywords.Contains(raw.ToLowerInvariant()))
                {
                    continue;
                }

                string token = SystemFirewallRuleMapper.NormalizeAddressToken(raw);
                int dash = token.IndexOf('-');
                string first = dash > 0 ? token[..dash] : token;
                string last = dash > 0 ? token[(dash + 1)..] : token;
                if (!System.Net.IPAddress.TryParse(first, out var start) ||
                    !System.Net.IPAddress.TryParse(last, out var end) ||
                    !LocalBlocks.Any(block => Within(block, start) && Within(block, end)))
                {
                    return false;
                }
            }

            return true;
        }

        private static bool Within((System.Net.IPAddress Start, System.Net.IPAddress End) block, System.Net.IPAddress address)
        {
            if (address.IsIPv4MappedToIPv6)
            {
                address = address.MapToIPv4();
            }

            return block.Start.AddressFamily == address.AddressFamily &&
                   Compare(block.Start, address) <= 0 &&
                   Compare(address, block.End) <= 0;
        }

        private static int Compare(System.Net.IPAddress left, System.Net.IPAddress right)
        {
            byte[] a = left.GetAddressBytes();
            byte[] b = right.GetAddressBytes();
            for (int i = 0; i < a.Length; i++)
            {
                int diff = a[i].CompareTo(b[i]);
                if (diff != 0)
                {
                    return diff;
                }
            }

            return 0;
        }
    }
}
