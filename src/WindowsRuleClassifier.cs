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
    /// - its program is a file in a folder only administrators can change that is either inside
    ///   the Windows folder or signed by Microsoft; or
    /// - it blocks, or only reaches local addresses (kernel and program-less rules); or
    /// - its name or group is a built-in label (a resource string of a module in such a folder,
    ///   or of a Microsoft app package) AND the rule is narrow: a service, an app package, a
    ///   protocol other than TCP/UDP, or TCP/UDP with specific ports.
    ///
    /// A label is plain text: any installer can copy "@FirewallAPI.dll,-28502" into its own rule.
    /// So a label alone never vouches for an Allow rule that opens every port of every program.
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
                change.Status, change.RemoteAddresses,
                new RuleReach(change.Rule.Protocol, change.LocalPorts, change.RemotePorts, change.ServiceName, change.Rule.LocalAppPackageId),
                ResourceStringExists);

        /// <summary>What a rule opens besides its program and remote addresses.</summary>
        internal readonly record struct RuleReach(
            int Protocol = AnyProtocol,
            string? LocalPorts = null,
            string? RemotePorts = null,
            string? ServiceName = null,
            string? PackageId = null);

        private const int AnyProtocol = 256;

        internal static bool IsWindowsRule(
            string? name,
            string? grouping,
            string? applicationName,
            string? publisher,
            Func<string, bool> isProtectedFile,
            string? action = null,
            string? remoteAddresses = null,
            RuleReach reach = default,
            Func<string, bool>? resourceExists = null)
        {
            string program = applicationName?.Trim() ?? string.Empty;
            if (program.Length > 0 && program != "*" && !program.Equals("System", StringComparison.OrdinalIgnoreCase))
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

            // The kernel ("System"), "*" and no program at all: anyone can create such a rule, and
            // an Allow without a program opens the port for every application. It counts as
            // Windows' own only when it cannot open much.
            bool cannotOpenMuch = string.Equals(action?.Trim(), "Block", StringComparison.OrdinalIgnoreCase) ||
                                  IsLocalOnlyScope(remoteAddresses);
            if (cannotOpenMuch && program.Equals("System", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (!cannotOpenMuch && !IsNarrow(reach))
            {
                return false;
            }

            return IsSystemResourceReference(grouping, isProtectedFile, resourceExists) ||
                   IsSystemResourceReference(name, isProtectedFile, resourceExists) ||
                   IsMicrosoftPackageReference(grouping) ||
                   IsMicrosoftPackageReference(name);
        }

        /// <summary>
        /// True when a rule is tied to a service or app package, uses a protocol other than
        /// TCP/UDP (ICMP, IPv6, GRE...), or names specific TCP/UDP ports. "Any protocol, any port"
        /// is not narrow.
        /// </summary>
        internal static bool IsNarrow(RuleReach reach)
        {
            if (!IsAnyValue(reach.ServiceName) || !string.IsNullOrWhiteSpace(reach.PackageId))
            {
                return true;
            }

            return reach.Protocol switch
            {
                AnyProtocol or 0 => false,
                6 or 17 => !IsAnyValue(reach.LocalPorts) || !IsAnyValue(reach.RemotePorts),
                _ => true,
            };
        }

        private static bool IsAnyValue(string? value) =>
            string.IsNullOrWhiteSpace(value) || value.Trim() == "*" ||
            value.Trim().Equals("Any", StringComparison.OrdinalIgnoreCase);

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
        internal static bool IsSystemResourceReference(string? value, Func<string, bool> isProtectedFile, Func<string, bool>? resourceExists = null)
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

            // The module must be Windows' own and the string must really exist in it:
            // "@FirewallAPI.dll,-1" names a real file but no real label.
            return isProtectedFile(module) && (resourceExists?.Invoke(value.Trim()) ?? true);
        }

        [System.Runtime.InteropServices.DllImport("shlwapi.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, ExactSpelling = true)]
        private static extern int SHLoadIndirectString(string pszSource, System.Text.StringBuilder pszOutBuf, uint cchOutBuf, IntPtr ppvReserved);

        private static readonly ConcurrentDictionary<string, bool> ResourceStringCache = new(StringComparer.OrdinalIgnoreCase);

        /// <summary>True when Windows can load the "@module,-id" string (it exists and is not empty).</summary>
        private static bool ResourceStringExists(string reference) =>
            ResourceStringCache.GetOrAdd(reference, static r =>
            {
                try
                {
                    var buffer = new System.Text.StringBuilder(1024);
                    return SHLoadIndirectString(r, buffer, (uint)buffer.Capacity, IntPtr.Zero) == 0 && buffer.Length > 0;
                }
                catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
                {
                    return false;
                }
            });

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

        // Private, loopback, link-local and multicast blocks (start, end). CGNAT (100.64.0.0/10)
        // is left out: it is the carrier's shared network, or a VPN overlay such as Tailscale,
        // not the user's own LAN.
        private static readonly (System.Net.IPAddress Start, System.Net.IPAddress End)[] LocalBlocks =
        [
            (System.Net.IPAddress.Parse("10.0.0.0"), System.Net.IPAddress.Parse("10.255.255.255")),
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
