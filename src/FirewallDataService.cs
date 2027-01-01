using System.IO;
using System.Linq;
using MinimalFirewall.TypedObjects;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using System.Diagnostics;
using System;

namespace MinimalFirewall
{
    public enum MfwRuleStatus { None, MfwAllow, MfwBlock, ServiceAllowIgnored }

    public class FirewallDataService(WildcardRuleService wildcardRuleService, UwpService uwpService, RuleTimestampService ruleTimestampService, IFirewallRuleQueryBackend ruleQueryBackend)
    {
        [System.Runtime.InteropServices.DllImport("shlwapi.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, ExactSpelling = true)]
        private static extern int SHLoadIndirectString(string pszSource, System.Text.StringBuilder pszOutBuf, uint cchOutBuf, IntPtr ppvReserved);
        private readonly WildcardRuleService _wildcardRuleService = wildcardRuleService;
        private readonly UwpService _uwpService = uwpService;
        private readonly RuleTimestampService _ruleTimestampService = ruleTimestampService;
        private readonly IFirewallRuleQueryBackend _ruleQueryBackend = ruleQueryBackend;
        private readonly SlidingCache _localCache = new();
        private const string ServicesCacheKey = "ServicesList";
        private const string MfwRulesCacheKey = "MfwRulesList";
        private const string AggregatedRulesCacheKey = "AggregatedRulesList";

        public void ClearAggregatedRulesCache()
        {
            _localCache.Remove(AggregatedRulesCacheKey);
        }

        public void InvalidateRuleCache()
        {
            _localCache.Remove(MfwRulesCacheKey);
            _localCache.Remove(AggregatedRulesCacheKey);
        }

        public List<ServiceViewModel> GetCachedServicesWithExePaths()
        {
            if (_localCache.TryGetValue(ServicesCacheKey, out List<ServiceViewModel>? services) && services != null)
            {
                return services;
            }

            services = SystemDiscoveryService.GetServicesWithExePaths();
            _localCache.Set(ServicesCacheKey, services, TimeSpan.FromMinutes(10));
            return services;
        }

        public List<UwpApp> LoadUwpAppsFromCache()
        {
            return _uwpService.LoadUwpAppsFromCache();
        }

        private int _uwpScanInProgress;

        // UWP friendly-name resolution reads only the uwp_apps.json cache, so a
        // forced refresh must actually run the scan that populates it. First run
        // (empty cache) is awaited so names resolve immediately; afterwards the
        // scan runs in the background because PowerShell/Get-AppxPackage takes
        // seconds and this is called on every rules-tab rescan.
        public async Task RefreshUwpAppsAsync(CancellationToken token)
        {
            if (Interlocked.CompareExchange(ref _uwpScanInProgress, 1, 0) == 1)
            {
                return;
            }

            bool releaseInline = true;
            try
            {
                if (_uwpService.LoadUwpAppsFromCache().Count == 0)
                {
                    try
                    {
                        await _uwpService.GetUwpAppsAsync(token);
                    }
                    catch (OperationCanceledException)
                    {
                    }
                }
                else
                {
                    releaseInline = false;
                    _ = RefreshUwpCacheInBackgroundAsync();
                }
            }
            finally
            {
                if (releaseInline)
                {
                    Interlocked.Exchange(ref _uwpScanInProgress, 0);
                }
            }
        }

        private async Task RefreshUwpCacheInBackgroundAsync()
        {
            try
            {
                await _uwpService.GetUwpAppsAsync(CancellationToken.None);
            }
            catch (Exception ex)
            {
                AppLog.Report($"[WARN] Background UWP cache refresh failed: {ex.Message}");
            }
            finally
            {
                Interlocked.Exchange(ref _uwpScanInProgress, 0);
            }
        }

        private sealed record MfwRuleFetchResult(bool Succeeded, List<AdvancedRuleViewModel> Rules);

        private Task<MfwRuleFetchResult> FetchAllMfwRulesAsync(CancellationToken token)
        {
            return Task.Run(() =>
            {
                var queryResult = _ruleQueryBackend.GetAllRuleSnapshots();
                if (!queryResult.Succeeded || queryResult.Value == null)
                {
                    string reason = queryResult.Error
                        ?? queryResult.Exception?.Message
                        ?? "The query backend returned no rule snapshot data.";
                    AppLog.Report($"[WARN] GetAllRuleSnapshots failed: {reason}");
                    return new MfwRuleFetchResult(false, []);
                }

                // The query backend owns all COM objects. This layer receives only plain snapshots.
                var mfwRules = queryResult.Value.Select(CreateAdvancedRuleViewModel).ToList();

                if (token.IsCancellationRequested)
                {
                    return new MfwRuleFetchResult(false, []);
                }

                // Stamp first-seen times, prune stale entries, persist if dirty.
                // First refresh after install treats all observed rules as baseline (Unknown).
                var now = DateTime.UtcNow;
                bool isBaseline = _ruleTimestampService.IsBaselineSession;
                var activeNames = new List<string>(mfwRules.Count);
                foreach (var rule in mfwRules)
                {
                    if (string.IsNullOrEmpty(rule.Name))
                    {
                        continue;
                    }

                    rule.DateAdded = _ruleTimestampService.EnsureStamped(rule.Name, now, isBaseline);
                    activeNames.Add(rule.Name);
                }
                _ruleTimestampService.PruneTo(activeNames);
                _ruleTimestampService.Flush();
                if (isBaseline)
                {
                    _ruleTimestampService.EndBaselineSession();
                }

                return new MfwRuleFetchResult(true, mfwRules);
            }, token);
        }

        // Do not export the UI's cached, enabled-only aggregate, or unrelated Windows
        // rules. An incomplete read must never replace a known-good backup.
        internal Task<List<AdvancedRuleViewModel>> GetRulesForBackupAsync()
            => Task.Run(() =>
            {
                var result = _ruleQueryBackend.GetAllRuleSnapshots();
                if (!result.Succeeded || result.Value is null || result.RuleFailures.Count != 0)
                {
                    throw new InvalidOperationException(
                        "Could not read a complete firewall rule snapshot. The backup has not been written.",
                        result.Exception);
                }

                return result.Value
                    .Where(rule => MfwRuleGroups.IsMfwGroup(rule.Grouping))
                    .Select(snapshot =>
                    {
                        var rule = CreateAdvancedRuleViewModel(snapshot);
                        rule.DateAdded = _ruleTimestampService.Get(rule.Name);
                        return rule;
                    }).ToList();
            });

        private static string MergeDistinct(IEnumerable<string> items)
        {
            var distinctItems = items.Where(p => !string.IsNullOrEmpty(p) && p != "*").Distinct().ToList();
            return distinctItems.Count > 0 ? string.Join(", ", distinctItems) : "*";
        }

        public async Task<List<AdvancedRuleViewModel>> GetMfwRulesAsync(CancellationToken token)
        {
            if (_localCache.TryGetValue(MfwRulesCacheKey, out List<AdvancedRuleViewModel>? cached) && cached != null)
            {
                return cached;
            }

            var fetchResult = await FetchAllMfwRulesAsync(token);

            // A failed or cancelled query is not an empty result. Do not cache it:
            // a transient Windows Firewall failure must be retried on the next request.
            if (fetchResult.Succeeded && !token.IsCancellationRequested)
            {
                _localCache.Set(MfwRulesCacheKey, fetchResult.Rules, TimeSpan.FromMinutes(10));
            }

            return fetchResult.Rules;
        }

        public async Task<List<AggregatedRuleViewModel>> GetAggregatedRulesAsync(CancellationToken token, IProgress<int>? progress = null)
        {
            if (_localCache.TryGetValue(AggregatedRulesCacheKey, out List<AggregatedRuleViewModel>? cachedRules) && cachedRules != null)
            {
                progress?.Report(100);
                return cachedRules;
            }

            var allMfwRules = await GetMfwRulesAsync(token);
            if (token.IsCancellationRequested)
            {
                return [];
            }

            var aggregatedRules = await Task.Run(() =>
            {
                int totalRules = allMfwRules.Count;
                if (totalRules == 0)
                {
                    progress?.Report(100);
                    return [];
                }

                var groupedByGroupingAndProtocol = allMfwRules
                    .Where(r => r.IsEnabled)
                    .GroupBy(r => (r.Grouping, r.ApplicationName, r.ServiceName, r.Protocol,
                        PackageId: r.LocalAppPackageId?.ToUpperInvariant() ?? string.Empty,
                        LocalUser: r.LocalUser ?? string.Empty,
                        LegacyPackage: FirewallPackageScope.LegacyIdentity(r.Description),
                        Temporary: TemporaryGrantGuard.IsReserved(r) ? r.Name : string.Empty))
                    .ToList();

                var aggRules = new List<AggregatedRuleViewModel>();
                int processedCount = 0;

                foreach (var group in groupedByGroupingAndProtocol)
                {
                    if (token.IsCancellationRequested)
                    {
                        return [];
                    }

                    var groupList = group.ToList();
                    aggRules.Add(CreateAggregatedViewModelForRuleGroup(groupList));
                    processedCount += groupList.Count;
                    progress?.Report((processedCount * 100) / totalRules);
                }

                // Translate UWP names 
                var uwpApps = LoadUwpAppsFromCache();
                foreach (var agg in aggRules)
                {
                    if (agg.Type == RuleType.UWP)
                    {
                        var firstRule = agg.UnderlyingRules.FirstOrDefault();
                        string? resolvedName = null;

                        // Ask Windows to natively translate the internal ms-resource string (e.g., gets "Live Captions" instead of "Livtop")
                        var resourceStrings = new[] { agg.Description, agg.Grouping, firstRule?.Description, firstRule?.Grouping };
                        foreach (var resString in resourceStrings)
                        {
                            if (!string.IsNullOrWhiteSpace(resString) && resString.StartsWith("@{"))
                            {
                                var outBuf = new System.Text.StringBuilder(1024);
                                if (SHLoadIndirectString(resString, outBuf, (uint)outBuf.Capacity, IntPtr.Zero) == 0)
                                {
                                    resolvedName = outBuf.ToString();
                                    break; 
                                }
                            }
                        }

                        // Use Windows name if available
                        if (!string.IsNullOrWhiteSpace(resolvedName) && !resolvedName.StartsWith("@"))
                        {
                            agg.Name = resolvedName;
                            continue;
                        }

                        // Fallback to cache and name-stripping 
                        var identifiers = new List<string> { agg.Name, agg.Grouping, agg.Description };
                        if (firstRule != null)
                        {
                            identifiers.Add(firstRule.Name);
                            if (!string.IsNullOrEmpty(firstRule.ApplicationName) && !firstRule.ApplicationName.StartsWith("S-1-15-2"))
                            {
                                identifiers.Add(firstRule.ApplicationName);
                            }
                        }

                        UwpApp? matchedApp = null;

                        foreach (var id in identifiers)
                        {
                            if (string.IsNullOrWhiteSpace(id)) continue;

                            string rawPackageString = id.Replace("@{", "").Split('?')[0].Trim('}');
                            if (string.IsNullOrWhiteSpace(rawPackageString) || rawPackageString == "*") continue;

                            matchedApp = uwpApps.FirstOrDefault(u =>
                            {
                                if (string.IsNullOrEmpty(u.PackageFamilyName)) return false;
                                if (string.Equals(u.PackageFamilyName, rawPackageString, StringComparison.OrdinalIgnoreCase)) return true;

                                string uwpBase = u.PackageFamilyName.Split('_')[0];
                                string uwpHash = u.PackageFamilyName.Split('_').Last();

                                return rawPackageString.StartsWith(uwpBase, StringComparison.OrdinalIgnoreCase) &&
                                       rawPackageString.EndsWith(uwpHash, StringComparison.OrdinalIgnoreCase);
                            });

                            if (matchedApp != null) break;
                        }

                        if (matchedApp != null && !string.IsNullOrWhiteSpace(matchedApp.Name))
                        {
                            agg.Name = matchedApp.Name;
                        }
                        else
                        {
                            string fallback = identifiers.FirstOrDefault(i => i != null && i.Contains('_'))?.Replace("@{", "")?.Split('?')[0]?.Trim('}') ?? agg.Name;
                            if (fallback.Contains('_'))
                            {
                                agg.Name = fallback.Split('_')[0];
                            }
                        }
                    }
                }

                progress?.Report(100);
                return aggRules.OrderBy(r => r.Name).ToList();
            }, token);

            if (token.IsCancellationRequested)
            {
                return [];
            }

            _localCache.Set(AggregatedRulesCacheKey, aggregatedRules, TimeSpan.FromMinutes(5));

            return aggregatedRules;
        }

        private static AggregatedRuleViewModel CreateAggregatedViewModelForRuleGroup(List<AdvancedRuleViewModel> group)
        {
            var firstRule = group[0];
            var commonName = GetCommonName(group);
            if (string.IsNullOrEmpty(commonName) || commonName.StartsWith('@'))
            {
                commonName = firstRule.Grouping ?? string.Empty;
            }

            var aggRule = new AggregatedRuleViewModel
            {
                Name = commonName,
                ApplicationName = firstRule.ApplicationName ?? string.Empty,
                ServiceName = firstRule.ServiceName ?? string.Empty,
                Protocol = firstRule.Protocol,
                ProtocolName = GetProtocolName(firstRule.Protocol),
                Type = DetermineRuleType(firstRule),
                UnderlyingRules = [.. group],
                IsEnabled = group.TrueForAll(r => r.IsEnabled),
                Profiles = firstRule.Profiles,
                Grouping = firstRule.Grouping ?? "",
                Description = firstRule.Description ?? "",
                DateAdded = group.Where(r => r.DateAdded.HasValue).Min(r => (DateTime?)r.DateAdded),
                AutoAllowedPublisher = group.Select(r => r.AutoAllowedPublisher).FirstOrDefault(p => !string.IsNullOrEmpty(p)) ?? ""
            };

            bool hasInAllow = group.Exists(r => r.Status == "Allow" && r.Direction.HasFlag(Directions.Incoming));
            bool hasOutAllow = group.Exists(r => r.Status == "Allow" && r.Direction.HasFlag(Directions.Outgoing));
            bool hasInBlock = group.Exists(r => r.Status == "Block" && r.Direction.HasFlag(Directions.Incoming));
            bool hasOutBlock = group.Exists(r => r.Status == "Block" && r.Direction.HasFlag(Directions.Outgoing));

            aggRule.InboundStatus = hasInAllow ? "Allow" : (hasInBlock ? "Block" : "-");
            if (hasInAllow && hasInBlock)
            {
                aggRule.InboundStatus = "Allow, Block";
            }

            aggRule.OutboundStatus = hasOutAllow ? "Allow" : (hasOutBlock ? "Block" : "-");
            if (hasOutAllow && hasOutBlock)
            {
                aggRule.OutboundStatus = "Allow, Block";
            }

            aggRule.LocalPorts = MergeDistinct(group.Select(r => r.LocalPorts));
            aggRule.RemotePorts = MergeDistinct(group.Select(r => r.RemotePorts));
            aggRule.LocalAddresses = MergeDistinct(group.Select(r => r.LocalAddresses));
            aggRule.RemoteAddresses = MergeDistinct(group.Select(r => r.RemoteAddresses));

            return aggRule;
        }

        private static string GetCommonName(List<AdvancedRuleViewModel> group)
        {
            if (group.Count == 0)
            {
                return string.Empty;
            }

            if (group.Count == 1)
            {
                return group[0].Name ?? string.Empty;
            }

            var names = group.Select(r => r.Name ?? string.Empty).ToList();
            string first = names[0];
            int commonPrefixLength = first.Length;

            foreach (string name in names.Skip(1))
            {
                commonPrefixLength = Math.Min(commonPrefixLength, name.Length);
                for (int i = 0; i < commonPrefixLength; i++)
                {
                    if (first[i] != name[i])
                    {
                        commonPrefixLength = i;
                        break;
                    }
                }
            }

            string commonPrefix = first[..commonPrefixLength].Trim();
            if (commonPrefix.EndsWith('-') || commonPrefix.EndsWith('('))
            {
                commonPrefix = commonPrefix[..^1].Trim();
            }

            return string.IsNullOrEmpty(commonPrefix) ? (group[0].Grouping ?? string.Empty) : commonPrefix;
        }


        private static RuleType DetermineRuleType(AdvancedRuleViewModel rule)
        {
            if (FirewallRuleCreationMapper.HasPackageScope(rule) ||
                 (rule.ApplicationName != null && rule.ApplicationName.StartsWith('@')) ||
                (rule.Name != null && rule.Name.StartsWith('@')))
            {
                return RuleType.UWP;
            }

            if (!string.IsNullOrEmpty(rule.ServiceName) && rule.ServiceName != "*")
            {
                return RuleType.Service;
            }

            if (!string.IsNullOrEmpty(rule.ApplicationName) && rule.ApplicationName != "*")
            {
                bool hasSpecifics = (!string.IsNullOrEmpty(rule.LocalPorts) && rule.LocalPorts != "*") ||
                                     (!string.IsNullOrEmpty(rule.RemotePorts) && rule.RemotePorts != "*") ||
                                     (!string.IsNullOrEmpty(rule.LocalAddresses) && rule.LocalAddresses != "*") ||
                                     (!string.IsNullOrEmpty(rule.RemoteAddresses) && rule.RemoteAddresses != "*");
                return hasSpecifics ? RuleType.Advanced : RuleType.Program;
            }
            return RuleType.Advanced;
        }

        private static string GetStr(string? val, string def) => string.IsNullOrEmpty(val) ? def : val;

        /// <summary>
        /// Whether an existing rule provably covers a blocked connection (upstream PR #201).
        /// See <see cref="BlockedConnectionRuleMatcher"/>.
        /// </summary>
        public async Task<MfwRuleStatus> CheckMfwRuleStatusAsync(PendingConnectionViewModel pending)
        {
            ArgumentNullException.ThrowIfNull(pending);

            var rules = await GetMfwRulesAsync(CancellationToken.None);
            if (rules == null)
            {
                AppLog.Report("[ERROR] CheckMfwRuleStatus: GetMfwRulesAsync() returned null unexpectedly.");
                return MfwRuleStatus.None;
            }

            return BlockedConnectionRuleMatcher.Evaluate(
                rules,
                pending,
                _ruleQueryBackend.GetActiveProfileTypes,
                BlockedConnectionRuleMatcher.IsOnLocalSubnet);
        }

        public void ClearCaches()
        {
            _localCache.Remove(ServicesCacheKey);
            InvalidateRuleCache();
        }


        public static AdvancedRuleViewModel CreateAdvancedRuleViewModel(FirewallRuleSnapshot rule)
        {
            string appName = rule.ApplicationName ?? string.Empty;
            string rawDescription = string.IsNullOrEmpty(rule.Description) ? "N/A" : rule.Description;
            string autoAllowedPublisher = string.Empty;
            if (rawDescription.StartsWith(MFWConstants.AutoAllowPublisherPrefix, StringComparison.OrdinalIgnoreCase))
            {
                int endIdx = rawDescription.IndexOf(']', MFWConstants.AutoAllowPublisherPrefix.Length);
                if (endIdx > 0)
                {
                    autoAllowedPublisher = rawDescription.Substring(
                        MFWConstants.AutoAllowPublisherPrefix.Length,
                        endIdx - MFWConstants.AutoAllowPublisherPrefix.Length);
                }
                rawDescription = string.Empty;
            }

            string serviceName = GetStr(rule.ServiceName, string.Empty);

            return new AdvancedRuleViewModel
            {
                Name = string.IsNullOrEmpty(rule.Name) ? "Unnamed Rule" : rule.Name,
                Description = rawDescription,
                LocalAppPackageId = rule.LocalAppPackageId,
                LocalUser = rule.LocalUser,
                IsEnabled = rule.IsEnabled,
                Status = rule.IsAllow ? "Allow" : "Block",
                Direction = (Directions)rule.Direction,
                ApplicationName = appName == "*" ? "*" : PathResolver.NormalizePath(appName),
                LocalPorts = GetStr(rule.LocalPorts, "*"),
                RemotePorts = GetStr(rule.RemotePorts, "*"),
                Protocol = rule.Protocol,
                ProtocolName = GetProtocolName(rule.Protocol),
                ServiceName = serviceName == "*" ? string.Empty : serviceName,
                LocalAddresses = GetStr(rule.LocalAddresses, "*"),
                RemoteAddresses = GetStr(rule.RemoteAddresses, "*"),
                Profiles = GetProfileString(rule.Profiles),
                Grouping = rule.Grouping ?? string.Empty,
                InterfaceTypes = string.IsNullOrEmpty(rule.InterfaceTypes) ? "All" : rule.InterfaceTypes,
                IcmpTypesAndCodes = rule.IcmpTypesAndCodes ?? string.Empty,
                AutoAllowedPublisher = autoAllowedPublisher
            };
        }

        private static string GetProtocolName(int protocolValue)
        {
            return protocolValue switch
            {
                6 => "TCP",
                17 => "UDP",
                1 => "ICMPv4",
                58 => "ICMPv6",
                2 => "IGMP",
                256 => "Any",
                _ => protocolValue.ToString(),
            };
        }


        private static string GetProfileString(int profiles)
        {
            const int ProfileDomain = 1;
            const int ProfilePrivate = 2;
            const int ProfilePublic = 4;
            const int ProfileAll = 0x7FFFFFFF;

            if (profiles == ProfileAll)
            {
                return "All";
            }

            List<string> profileNames = [];
            if ((profiles & ProfileDomain) != 0)
            {
                profileNames.Add("Domain");
            }

            if ((profiles & ProfilePrivate) != 0)
            {
                profileNames.Add("Private");
            }

            if ((profiles & ProfilePublic) != 0)
            {
                profileNames.Add("Public");
            }

            return string.Join(", ", profileNames);
        }

    }
}
