using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using MinimalFirewall.TypedObjects;

namespace MinimalFirewall
{
    /// <summary>
    /// Decides whether an existing firewall rule provably covers a connection reported by
    /// Windows Security Event 5157. Ported from upstream deminimis/minimalfirewall PR #201
    /// (issue #141) and its follow-up hardening (a554fb3).
    ///
    /// The popup used to be suppressed as soon as any rule matched the application and
    /// direction, even when that rule was disabled or limited to other ports, addresses,
    /// protocols or profiles; the connection then stayed blocked with no popup. A rule now
    /// suppresses the popup only when every one of its restrictions is proven to cover the
    /// event. Anything that cannot be proven (keywords such as RPC, interface restrictions,
    /// ICMP type filters, an unknown active profile) leaves the popup eligible.
    /// </summary>
    public static class BlockedConnectionRuleMatcher
    {
        public const int ProfileDomain = 1;
        public const int ProfilePrivate = 2;
        public const int ProfilePublic = 4;
        private const int KnownProfiles = ProfileDomain | ProfilePrivate | ProfilePublic;
        private const int ProtocolAny = 256;

        private static readonly char[] Separators = [',', ' '];

        /// <param name="rules">Rules to evaluate. Null entries are ignored.</param>
        /// <param name="pending">The blocked connection, with local and remote endpoints.</param>
        /// <param name="getActiveProfiles">
        /// Bitmask of the active firewall profiles (Domain = 1, Private = 2, Public = 4).
        /// Called at most once, and only when a profile-specific rule is a candidate.
        /// 0 means unknown, so profile-specific rules are not proven.
        /// </param>
        /// <param name="isOnLocalSubnet">Whether an address is on a subnet of an active local adapter.</param>
        public static MfwRuleStatus Evaluate(
            IEnumerable<AdvancedRuleViewModel?> rules,
            PendingConnectionViewModel pending,
            Func<int> getActiveProfiles,
            Func<IPAddress, bool> isOnLocalSubnet)
        {
            ArgumentNullException.ThrowIfNull(rules);
            ArgumentNullException.ThrowIfNull(pending);
            ArgumentNullException.ThrowIfNull(getActiveProfiles);
            ArgumentNullException.ThrowIfNull(isOnLocalSubnet);

            if (!Enum.TryParse(pending.Direction, ignoreCase: true, out Directions eventDirection) ||
                eventDirection is not (Directions.Incoming or Directions.Outgoing))
            {
                AppLog.Report($"[CheckMfwRuleStatus] Invalid direction: {pending.Direction}");
                return MfwRuleStatus.None;
            }

            if (!int.TryParse(pending.Protocol, out int eventProtocol) ||
                eventProtocol is < 0 or > 255)
            {
                AppLog.Report($"[CheckMfwRuleStatus] Invalid protocol: {pending.Protocol}");
                return MfwRuleStatus.None;
            }

            string eventApp = string.IsNullOrWhiteSpace(pending.AppPath)
                ? string.Empty
                : PathResolver.NormalizePath(pending.AppPath);
            HashSet<string>? eventServices = GetEventServices(pending.ServiceName);

            bool foundAllow = false;
            bool foundServiceAllow = false;
            bool? accountBlocks = null;

            // Event 5157 names neither the service nor the account that connected from a service host.
            bool accountMatters = eventDirection == Directions.Outgoing && eventProtocol is (6 or 17) &&
                                  SharedServiceHost.IsServiceHost(eventApp);
            int? activeProfiles = null;

            foreach (AdvancedRuleViewModel? rule in rules)
            {
                if (rule == null ||
                    !rule.IsEnabled ||
                    !rule.Direction.HasFlag(eventDirection) ||
                    !RuleTargetMatches(rule, eventApp, eventServices) ||
                    !ProtocolMatches(rule.Protocol, eventProtocol) ||
                    !RuleRestrictionsCoverEvent(rule, pending, eventProtocol, isOnLocalSubnet) ||
                    !RuleCanBeProvenFrom5157(rule, eventProtocol))
                {
                    continue;
                }

                if (!IsAllProfiles(rule.Profiles))
                {
                    activeProfiles ??= getActiveProfiles();
                    if (!CoversProfiles(rule.Profiles, activeProfiles.Value))
                    {
                        AppLog.Report(
                            $"[CheckMfwRuleStatus] Rule '{rule.Name}' profiles '{rule.Profiles}' " +
                            $"do not cover active profiles {activeProfiles.Value}.");
                        continue;
                    }
                }

                bool isBlock = rule.Status.Equals("Block", StringComparison.OrdinalIgnoreCase);
                if (accountMatters && !string.IsNullOrWhiteSpace(rule.LocalUser))
                {
                    accountBlocks = isBlock || accountBlocks == true;
                    continue;
                }

                if (isBlock)
                {
                    // A matching block rule wins: the connection is blocked by it anyway.
                    return MfwRuleStatus.MfwBlock;
                }

                if (rule.Status.Equals("Allow", StringComparison.OrdinalIgnoreCase))
                {
                    // Windows blocked the connection although this rule names its service. That happens
                    // when the service acts for a user account: the rule then does not apply.
                    if (accountMatters && !string.IsNullOrWhiteSpace(rule.ServiceName) && rule.ServiceName != "*")
                    {
                        foundServiceAllow = true;
                    }
                    else
                    {
                        foundAllow = true;
                    }
                }
            }

            if (foundAllow)
            {
                return MfwRuleStatus.MfwAllow;
            }

            // Without a rule for the service, the connection may not be the account's: ask.
            return !foundServiceAllow ? MfwRuleStatus.None
                : accountBlocks switch
                {
                    true => MfwRuleStatus.MfwBlock,
                    false => MfwRuleStatus.MfwAllow,
                    null => MfwRuleStatus.ServiceAllowIgnored
                };
        }

        internal static HashSet<string>? GetEventServices(string? serviceNames)
        {
            if (string.IsNullOrWhiteSpace(serviceNames))
            {
                return null;
            }

            HashSet<string> services = serviceNames
                .Split(Separators, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Where(service => !service.Equals("Unknown", StringComparison.OrdinalIgnoreCase) &&
                                  !service.Equals("Service", StringComparison.OrdinalIgnoreCase))
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            return services.Count == 0 ? null : services;
        }

        private static bool RuleTargetMatches(
            AdvancedRuleViewModel rule,
            string eventApp,
            HashSet<string>? eventServices)
        {
            // Event 5157 does not establish which AppContainer package owns the process.
            if (FirewallRuleCreationMapper.HasPackageScope(rule))
                return false;

            bool ruleHasApp = !string.IsNullOrWhiteSpace(rule.ApplicationName) && rule.ApplicationName != "*";
            bool ruleHasService = !string.IsNullOrWhiteSpace(rule.ServiceName) && rule.ServiceName != "*";

            // A rule without an application or service target is a port/address rule; it is
            // not attributed to this application.
            if (!ruleHasApp && !ruleHasService)
            {
                return false;
            }

            if (ruleHasApp &&
                (eventApp.Length == 0 ||
                 !string.Equals(rule.ApplicationName, eventApp, StringComparison.OrdinalIgnoreCase)))
            {
                return false;
            }

            if (ruleHasService &&
                (eventServices == null || !eventServices.Contains(rule.ServiceName)))
            {
                return false;
            }

            return true;
        }

        private static bool ProtocolMatches(int ruleProtocol, int eventProtocol)
            => ruleProtocol == ProtocolAny || ruleProtocol == eventProtocol;

        private static bool RuleRestrictionsCoverEvent(
            AdvancedRuleViewModel rule,
            PendingConnectionViewModel pending,
            int eventProtocol,
            Func<IPAddress, bool> isOnLocalSubnet)
        {
            // Ports only exist for TCP and UDP; Windows ignores port fields for other protocols.
            if (eventProtocol is 6 or 17 &&
                (!Covers(rule.LocalPorts, pending.LocalPort, PortMatches) ||
                 !Covers(rule.RemotePorts, pending.RemotePort, PortMatches)))
            {
                return false;
            }

            // LocalSubnet is only trusted on rules Minimal Firewall created itself.
            bool allowLocalSubnet = MfwRuleGroups.IsMfwGroup(rule.Grouping) ||
                                    MfwRuleGroups.IsReenableTargetGroup(rule.Grouping);

            bool AddressCovers(string ruleValue, string eventValue)
                => AddressMatches(ruleValue, eventValue, allowLocalSubnet, isOnLocalSubnet);

            return Covers(rule.LocalAddresses, pending.LocalAddress, AddressCovers) &&
                   Covers(rule.RemoteAddresses, pending.RemoteAddress, AddressCovers);
        }

        private static bool RuleCanBeProvenFrom5157(AdvancedRuleViewModel rule, int eventProtocol)
        {
            if (!string.IsNullOrWhiteSpace(rule.InterfaceTypes) &&
                !rule.InterfaceTypes.Equals("All", StringComparison.OrdinalIgnoreCase))
            {
                // Event 5157 does not report the interface type.
                return false;
            }

            if (eventProtocol is 1 or 58 && !IsAny(rule.IcmpTypesAndCodes))
            {
                // Event 5157 does not report the ICMP type and code.
                return false;
            }

            return true;
        }

        private static bool IsAny(string? value)
            => string.IsNullOrWhiteSpace(value) || value.Trim() == "*";

        private static bool IsAllProfiles(string? profiles)
            => profiles != null && profiles.Trim().Equals("All", StringComparison.OrdinalIgnoreCase);

        private static bool Covers(string? ruleValues, string? eventValue, Func<string, string, bool> matches)
        {
            if (IsAny(ruleValues))
            {
                return true;
            }

            // The rule is restricted but the event does not say which value it used.
            if (IsAny(eventValue))
            {
                return false;
            }

            string trimmedEventValue = eventValue!.Trim();
            return ruleValues!
                .Split(Separators, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Any(ruleValue => matches(ruleValue, trimmedEventValue));
        }

        internal static bool PortMatches(string rulePort, string eventPort)
        {
            if (!ushort.TryParse(eventPort, out ushort port))
            {
                return false;
            }

            // Only numeric ports and ranges are provable. Keywords such as RPC, RPC-EPMap or
            // IPHTTPS resolve to ports chosen at run time.
            string[] parts = rulePort.Split('-');
            if (parts.Length == 1 && ushort.TryParse(parts[0], out ushort single))
            {
                return port == single;
            }

            if (parts.Length == 2 &&
                ushort.TryParse(parts[0], out ushort begin) &&
                ushort.TryParse(parts[1], out ushort end))
            {
                return port >= Math.Min(begin, end) && port <= Math.Max(begin, end);
            }

            return false;
        }

        internal static bool CoversProfiles(string? ruleProfiles, int activeProfiles)
        {
            int activeMask = activeProfiles & KnownProfiles;
            if (activeMask == 0 || string.IsNullOrWhiteSpace(ruleProfiles))
            {
                // Unknown active profile or unknown rule profile: nothing is proven.
                return false;
            }

            if (IsAllProfiles(ruleProfiles))
            {
                return true;
            }

            int ruleMask = 0;
            foreach (string profile in ruleProfiles.Split(
                         ',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                ruleMask |= profile.ToUpperInvariant() switch
                {
                    "DOMAIN" => ProfileDomain,
                    "PRIVATE" => ProfilePrivate,
                    "PUBLIC" => ProfilePublic,
                    _ => 0
                };
            }

            // The rule must apply to every active profile, not just one of them.
            return ruleMask != 0 && (ruleMask & activeMask) == activeMask;
        }

        internal static bool AddressMatches(
            string ruleAddress,
            string eventAddress,
            bool allowLocalSubnet,
            Func<IPAddress, bool> isOnLocalSubnet)
        {
            if (!IPAddress.TryParse(eventAddress, out IPAddress? eventIp))
            {
                return false;
            }

            eventIp = RemoveScopeId(eventIp);

            if (ruleAddress.Equals("LocalSubnet", StringComparison.OrdinalIgnoreCase))
            {
                return allowLocalSubnet && isOnLocalSubnet(eventIp);
            }

            // Other keywords (DNS, DHCP, DefaultGateway, Intranet, ...) are not provable here.
            return IPAddressRange.TryParse(ruleAddress, out IPAddressRange? range) &&
                   range.Contains(eventIp);
        }

        private static IPAddress RemoveScopeId(IPAddress address)
            => address.AddressFamily == AddressFamily.InterNetworkV6 && address.ScopeId != 0
                ? new IPAddress(address.GetAddressBytes())
                : address;

        /// <summary>Whether an address is on the subnet of an active local network adapter.</summary>
        public static bool IsOnLocalSubnet(IPAddress address)
        {
            ArgumentNullException.ThrowIfNull(address);

            if (IPAddress.IsLoopback(address))
            {
                return true;
            }

            try
            {
                foreach (NetworkInterface adapter in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (adapter.OperationalStatus != OperationalStatus.Up)
                    {
                        continue;
                    }

                    foreach (UnicastIPAddressInformation unicast in adapter.GetIPProperties().UnicastAddresses)
                    {
                        if (PrefixMatches(RemoveScopeId(unicast.Address), address, unicast.PrefixLength))
                        {
                            return true;
                        }
                    }
                }
            }
            catch (NetworkInformationException ex)
            {
                AppLog.Report($"[CheckMfwRuleStatus] Could not enumerate local subnets: {ex.Message}");
            }

            return false;
        }

        internal static bool PrefixMatches(IPAddress first, IPAddress second, int prefixLength)
        {
            byte[] firstBytes = first.GetAddressBytes();
            byte[] secondBytes = second.GetAddressBytes();

            if (firstBytes.Length != secondBytes.Length ||
                prefixLength < 0 ||
                prefixLength > firstBytes.Length * 8)
            {
                return false;
            }

            int wholeBytes = prefixLength / 8;
            int remainingBits = prefixLength % 8;

            for (int i = 0; i < wholeBytes; i++)
            {
                if (firstBytes[i] != secondBytes[i])
                {
                    return false;
                }
            }

            if (remainingBits == 0)
            {
                return true;
            }

            int mask = (0xFF << (8 - remainingBits)) & 0xFF;
            return (firstBytes[wholeBytes] & mask) == (secondBytes[wholeBytes] & mask);
        }
    }
}
