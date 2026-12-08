using DarkModeForms;
using Firewall.Traffic.ViewModels;
using Microsoft.VisualBasic.ApplicationServices;
using MinimalFirewall.TypedObjects;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace MinimalFirewall
{
    public class MainViewModel : ObservableViewModel, IDisposable
    {
        private readonly IFirewallRuleUpdateBackend _ruleUpdateBackend;
        private readonly WildcardRuleService _wildcardRuleService;
        private readonly BackgroundFirewallTaskService _backgroundTaskService;
        private readonly FirewallDataService _dataService;
        private readonly FirewallSentryService _firewallSentryService;
        private readonly FirewallEventListenerService _eventListenerService;
        private readonly AppSettings _appSettings = null!;
        private readonly UserActivityLogger _activityLogger;
        private readonly FirewallActionsService _actionsService;
        private readonly FirewallSnapshotService _snapshotService;
        private readonly RuleCommandCoordinator _ruleCommandCoordinator;

        private readonly ConcurrentDictionary<uint, (string Name, string Path, string ServiceName)> _processCache = new();

        private readonly System.Threading.Timer? _sentryRefreshDebounceTimer;
        private readonly System.Threading.Timer? _dnsRefreshTimer;
        private readonly System.Threading.SynchronizationContext? _uiContext;

        private int _isDnsRefreshing = 0;

        public TrafficMonitorViewModel TrafficMonitorViewModel { get; }
        public ObservableCollection<PendingConnectionViewModel> PendingConnections { get; } = [];

        /// <summary>Upper bound on <see cref="ReportedBlockedAttempts"/>; the oldest entries are dropped first.</summary>
        internal const int MaxReportedBlockedAttempts = 500;

        /// <summary>
        /// Session history of blocked attempts, one entry per distinct application, direction,
        /// protocol, service and remote endpoint, kept even after the pending item is handled.
        /// </summary>
        public ObservableCollection<PendingConnectionViewModel> ReportedBlockedAttempts { get; } = [];
        public List<AggregatedRuleViewModel> AllAggregatedRules { get; private set; } = [];
        public SortableBindingList<AggregatedRuleViewModel> VirtualRulesData { get; private set; } = new([]);
        public List<FirewallRuleChange> SystemChanges { get; private set; } = [];
        public int UnseenSystemChangesCount => SystemChanges.Count(c => c.Rule.IsEnabled);

        public event Action? RulesListUpdated;
        public event Action? SystemChangesUpdated;
        public event Action<PendingConnectionViewModel>? PopupRequired;
        public event Action<FirewallRuleChange>? RulePopupRequired;
        public event Action<PendingConnectionViewModel>? DashboardActionProcessed;
        public event Action<string>? StatusTextChanged;

        /// <summary>Raised on the UI thread when the Lockdown check finds a problem.</summary>
        public event Action<LockdownHealthReport>? LockdownHealthProblem;

        /// <summary>Reads Windows' own network status for the Lockdown check.</summary>
        public INetworkConnectivityReader ConnectivityReader { get; set; } = new WindowsNetworkConnectivityReader();

        /// <summary>How long the Lockdown check waits for Windows to re-evaluate connectivity.</summary>
        public TimeSpan LockdownHealthDelay { get; set; } = TimeSpan.FromSeconds(20);

        private CancellationTokenSource? _lockdownHealthCts;

        public MainViewModel(
            IFirewallRuleUpdateBackend ruleUpdateBackend,
            WildcardRuleService wildcardRuleService,
            BackgroundFirewallTaskService backgroundTaskService,
            FirewallDataService dataService,
            FirewallSentryService firewallSentryService,
            TrafficMonitorViewModel trafficMonitorViewModel,
            FirewallEventListenerService eventListenerService,
            AppSettings appSettings,
            UserActivityLogger activityLogger,
            FirewallActionsService actionsService,
            bool startBackgroundServices = true)
        {
            _ruleUpdateBackend = ruleUpdateBackend;
            _wildcardRuleService = wildcardRuleService;
            _backgroundTaskService = backgroundTaskService;
            _dataService = dataService;
            _firewallSentryService = firewallSentryService;
            TrafficMonitorViewModel = trafficMonitorViewModel;
            _eventListenerService = eventListenerService;
            _appSettings = appSettings;
            _activityLogger = activityLogger;
            _actionsService = actionsService;
            _ruleCommandCoordinator = new RuleCommandCoordinator(_backgroundTaskService);

            _snapshotService = new FirewallSnapshotService();
            _uiContext = System.Threading.SynchronizationContext.Current;

            // Tests can exercise the view-model state transitions without starting
            // WMI/Event Log listeners, an immediate sentry scan, or recurring timers.
            if (startBackgroundServices)
            {
                _sentryRefreshDebounceTimer = new System.Threading.Timer(
                    DebouncedSentryRefresh,
                    null,
                    Timeout.Infinite,
                    Timeout.Infinite);

                _firewallSentryService.RuleSetChanged += OnRuleSetChanged;
                _eventListenerService.PendingConnectionDetected += OnPendingConnectionDetected;
                _backgroundTaskService.StatusChanged += OnBackgroundStatusChanged;

                DebouncedSentryRefresh(null);

                // Start 1 min after launch, then every 4 min or user defined.
                int dnsInterval = _appSettings != null && _appSettings.DnsRefreshIntervalMinutes > 0
                    ? _appSettings.DnsRefreshIntervalMinutes
                    : 4;
                _dnsRefreshTimer = new System.Threading.Timer(
                    async _ => await SafeRunDnsRefreshAsync(),
                    null,
                    TimeSpan.FromMinutes(1),
                    TimeSpan.FromMinutes(dnsInterval));
            }
        }

        /// <summary>
        /// Tri-state lockdown status. <see cref="FirewallPolicyState.Unknown"/> means the policy
        /// could not be read at all - it is not the same as "not locked down".
        /// </summary>
        private static readonly IFirewallBackend _policyBackend = new WindowsFirewallBackend();

        public static FirewallPolicyState LockdownState => _policyBackend.GetDefaultOutboundState();

        public static bool IsLockedDown => _policyBackend.GetDefaultOutboundState() == FirewallPolicyState.Block;


        public void ClearRulesCache()
        {
            _dataService.InvalidateRuleCache();
        }

        public void ClearRulesData()
        {
            ClearRulesCache();
            AllAggregatedRules.Clear();
            VirtualRulesData = _rulesCollectionCoordinator.Clear();
            RulesListUpdated?.Invoke();
        }

        public async Task RefreshRulesDataAsync(CancellationToken token, IProgress<int>? progress = null)
        {
            AllAggregatedRules = await _dataService.GetAggregatedRulesAsync(token, progress);
        }

        public async Task RefreshUwpAppsAsync(CancellationToken token)
        {
            await _dataService.RefreshUwpAppsAsync(token);
        }

        public async Task RefreshLiveConnectionsAsync(CancellationToken token, IProgress<int>? progress = null)
        {
            var vms = await Task.Run(() =>
            {
                progress?.Report(0);

                var connections = Firewall.Traffic.TcpTrafficTracker.GetConnections().Distinct().ToList();

                if (token.IsCancellationRequested)
                {
                    return [];
                }

                progress?.Report(20);

                var currentPids = connections.Select(c => c.ProcessId).Distinct().ToHashSet();

                // Cleanup old PIDs from cache
                foreach (var cachedPid in _processCache.Keys.ToArray())
                {
                    if (!currentPids.Contains(cachedPid))
                    {
                        _processCache.TryRemove(cachedPid, out _);
                    }
                }

                // Resolve new PIDs
                var pidsToResolve = currentPids.Where(pid => !_processCache.ContainsKey(pid)).ToList();
                int totalToResolve = pidsToResolve.Count > 0 ? pidsToResolve.Count : 1;
                int resolvedCount = 0;

                foreach (var pid in pidsToResolve)
                {
                    if (token.IsCancellationRequested)
                    {
                        break;
                    }

                    var info = ResolveProcessInfo(pid);
                    _processCache[pid] = info;

                    resolvedCount++;
                    int currentProgress = 20 + (resolvedCount * 60 / totalToResolve);
                    progress?.Report(currentProgress);
                }

                // Build ViewModels
                var viewModels = new List<TcpConnectionViewModel>(connections.Count);
                foreach (var conn in connections)
                {
                    if (!_processCache.TryGetValue(conn.ProcessId, out var info))
                    {
                        info = ($"PID: {conn.ProcessId}", string.Empty, string.Empty);
                    }

                    viewModels.Add(new TcpConnectionViewModel(conn, info, _backgroundTaskService));
                }

                progress?.Report(100);
                return viewModels;
            }, token);

            if (token.IsCancellationRequested)
            {
                return;
            }

            TrafficMonitorViewModel.ActiveConnections = new ObservableCollection<TcpConnectionViewModel>(vms);
        }

        private static (string Name, string Path, string ServiceName) ResolveProcessInfo(uint pid)
        {
            try
            {
                if (pid == 0)
                {
                    return ("System Idle", string.Empty, string.Empty);
                }

                if (pid == 4)
                {
                    return ("System", string.Empty, string.Empty);
                }

                using var p = Process.GetProcessById((int)pid);
                string name = p.ProcessName;
                string path = string.Empty;
                string serviceName = string.Empty;

                try
                {
                    ProcessModule? mainModule = p.MainModule;
                    path = mainModule?.FileName ?? string.Empty;
                }
                catch (Win32Exception ex) when (ex.NativeErrorCode == 5)
                {
                    path = "N/A (Access Denied)";
                }
                catch (InvalidOperationException)
                {
                    path = "N/A (Process Exited)";
                }
                catch (NotSupportedException)
                {
                    path = "N/A";
                }
                catch (Exception ex)
                {
                    Debug.WriteLine(
                        $"[WARN] ResolveProcessInfo failed to read main module " +
                        $"for PID {pid}: {ex.Message}");

                    path = "N/A";
                }

                if (name.Equals("svchost", StringComparison.OrdinalIgnoreCase))
                {
                    serviceName = SystemDiscoveryService.GetServicesByPID(pid.ToString());
                }
                return (name, path, serviceName);
            }
            catch (ArgumentException)
            {
                return ("(Exited)", string.Empty, string.Empty);
            }
            catch (Exception ex)
            {
                Debug.WriteLine($"[WARN] ResolveProcessInfo failed for PID {pid}: {ex.Message}");
                return ("Unknown", string.Empty, string.Empty);
            }
        }

        private async Task SafeRunDnsRefreshAsync()
        {
            // Prevent overlapping timer executions
            if (Interlocked.CompareExchange(ref _isDnsRefreshing, 1, 0) == 1) return;

            try
            {
                await RunDnsRefreshAsync();
            }
            finally
            {
                // Release lock when finished
                Interlocked.Exchange(ref _isDnsRefreshing, 0);
            }
        }

        private async Task RunDnsRefreshAsync()
        {
            try
            {
                _activityLogger.LogDebug("DNS Refresh: Starting background check for domain rules.");
                var mfwRules = await _dataService.GetMfwRulesAsync(CancellationToken.None);

                // Find all rules containing our hidden domain tag
                var domainRules = mfwRules.Where(r => r.Description != null && r.Description.Contains("[MFW-Domain:")).ToList();

                if (domainRules.Count == 0) return;

                bool rulesUpdated = false;

                foreach (var rule in domainRules)
                {
                    // Extract domain string. Example: "... [MFW-Domain: example.com, test.com]"
                    int startIndex = rule.Description.IndexOf("[MFW-Domain:") + 12;
                    int endIndex = rule.Description.IndexOf(']', startIndex);

                    if (startIndex >= 12 && endIndex > startIndex)
                    {
                        string domainsRaw = rule.Description[startIndex..endIndex].Trim();
                        var domains = domainsRaw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

                        var newIps = new List<string>();
                        bool anyResolveFailed = false;
                        foreach (var domain in domains)
                        {
                            try
                            {
                                var ips = await System.Net.Dns.GetHostAddressesAsync(domain);
                                newIps.AddRange(ips.Select(ip => ip.ToString()));
                            }
                            catch (Exception ex)
                            {
                                anyResolveFailed = true;
                                Debug.WriteLine($"[WARN] DNS Refresh: Failed to resolve '{domain}'. Keeping old IPs. {ex.Message}");
                            }
                        }

                        if (newIps.Count > 0)
                        {
                            var updatedIps = new HashSet<string>(newIps.Select(NormalizeIpEntry), StringComparer.OrdinalIgnoreCase);
                            var currentIps = SplitIpList(rule.RemoteAddresses);

                            // A domain that failed to resolve must keep its previously known
                            // IPs in the rule; dropping them would silently un-block it.
                            // Old IPs are only pruned when every domain resolves successfully.
                            if (anyResolveFailed)
                            {
                                updatedIps.UnionWith(currentIps);
                            }

                            // Compare as normalized sets: Windows stores single hosts with a
                            // /255.255.255.255 mask and DNS answer order varies per query.
                            if (!updatedIps.SetEquals(currentIps))
                            {
                                string newRemoteAddresses = string.Join(",", updatedIps);
                                _activityLogger.LogDebug($"DNS Refresh: IPs changed for '{rule.Name}'. Updating Windows Firewall.");
                                var updateResult = _ruleUpdateBackend.UpdateRemoteAddresses(rule.Name, newRemoteAddresses);
                                if (!updateResult.Succeeded)
                                {
                                    string hresult = updateResult.HResult.HasValue
                                        ? $"0x{updateResult.HResult.Value:X8}"
                                        : "n/a";
                                    _activityLogger.LogDebug(
                                        $"DNS Refresh: Could not update '{rule.Name}' [{updateResult.ErrorCode}], HRESULT {hresult}. " +
                                        $"{updateResult.Error} The previous local rule state was retained.");
                                    continue;
                                }

                                rule.RemoteAddresses = newRemoteAddresses; // Update local cache only after backend success
                                rulesUpdated = true;
                            }
                        }
                    }
                }

                if (rulesUpdated)
                {
                    // Force a UI refresh so the new IPs appear in the grid
                    if (_uiContext != null)
                    {
                        _uiContext.Post(_ => RulesListUpdated?.Invoke(), null);
                    }
                    else
                    {
                        RulesListUpdated?.Invoke();
                    }
                }
            }
            catch (Exception ex)
            {
                _activityLogger.LogException("Error during DNS background refresh", ex);
            }
        }

        private static HashSet<string> SplitIpList(string? addresses)
        {
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (string.IsNullOrWhiteSpace(addresses) || addresses == "*")
            {
                return set;
            }

            foreach (var entry in addresses.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                set.Add(NormalizeIpEntry(entry));
            }
            return set;
        }

        private static string NormalizeIpEntry(string entry)
        {
            // Windows Firewall stores single hosts as "x.x.x.x/255.255.255.255"
            // (or "/32", "/128"); strip the single-host mask so comparisons
            // don't see phantom changes.
            int slash = entry.IndexOf('/');
            if (slash > 0)
            {
                string mask = entry[(slash + 1)..];
                if (mask is "255.255.255.255" or "32" or "128")
                {
                    return entry[..slash];
                }
            }
            return entry;
        }

        public void UpdateDnsTimerInterval()
        {
            if (_dnsRefreshTimer == null) return;
            int dnsInterval = _appSettings.DnsRefreshIntervalMinutes > 0 ? _appSettings.DnsRefreshIntervalMinutes : 4;
            _dnsRefreshTimer.Change(TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(dnsInterval));
        }

        private readonly RulesCollectionCoordinator _rulesCollectionCoordinator = new();

        public void ApplyRulesFilters(string searchText, HashSet<RuleType> enabledTypes, bool showSystemRules)
        {
            VirtualRulesData = _rulesCollectionCoordinator.ApplyFilters(
                AllAggregatedRules,
                searchText,
                enabledTypes,
                showSystemRules);
            RulesListUpdated?.Invoke();
        }

        private void AddRuleAndRefresh(AggregatedRuleViewModel newRule)
        {
            newRule.DateAdded ??= DateTime.UtcNow;
            AllAggregatedRules.Add(newRule);
            // Re-apply the filters the Rules tab last used through the coordinator,
            // preserving the user's search text and checkboxes.
            VirtualRulesData = _rulesCollectionCoordinator.ReapplyLastFilters(AllAggregatedRules);
            RulesListUpdated?.Invoke();
        }

        private static Func<AggregatedRuleViewModel, object> GetRuleKeySelector(int columnIndex)
        {
            return columnIndex switch
            {
                2 => rule => rule.InboundStatus,
                3 => rule => rule.OutboundStatus,
                4 => rule => rule.ProtocolName,
                5 => rule => rule.LocalPorts,
                6 => rule => rule.RemotePorts,
                7 => rule => rule.LocalAddresses,
                8 => rule => rule.RemoteAddresses,
                9 => rule => rule.ApplicationName,
                10 => rule => rule.ServiceName,
                11 => rule => rule.Profiles,
                12 => rule => rule.Grouping,
                13 => rule => rule.Description,
                14 => rule => rule.DateAdded ?? DateTime.MinValue,
                15 => rule => rule.AutoAllowedPublisher,
                _ => rule => rule.Name,
            };
        }

        public void AddPendingConnection(PendingConnectionViewModel pending)
        {
            var matchingRule = _wildcardRuleService.Match(pending.AppPath);
            if (matchingRule != null)
            {
                if (matchingRule.Action.StartsWith("Allow", StringComparison.OrdinalIgnoreCase))
                {
                    var payload = new ApplyApplicationRulePayload
                    {
                        AppPaths = [pending.AppPath],
                        Action = matchingRule.Action,
                        WildcardSourcePath = matchingRule.FolderPath
                    };
                    _backgroundTaskService.EnqueueTask(new FirewallTask(FirewallTaskType.ApplyApplicationRule, payload, "Applying wildcard match..."));
                    return;
                }
                if (matchingRule.Action.StartsWith("Block", StringComparison.OrdinalIgnoreCase))
                {
                    return;
                }
            }

            bool alreadyPending = PendingConnections.Any(p => p.AppPath.Equals(pending.AppPath, StringComparison.OrdinalIgnoreCase));
            if (!alreadyPending)
            {
                PendingConnections.Add(pending);
            }
        }

        public void ProcessDashboardAction(PendingConnectionViewModel pending, string decision, bool trustPublisher = false)
        {
            _eventListenerService.SnoozeNotificationsForApp(pending.AppPath, TimeSpan.FromSeconds(5));

            // Release the lock 
            _eventListenerService.ClearPendingNotification(pending.AppPath, pending.Direction);

            var payload = new ProcessPendingConnectionPayload { PendingConnection = pending, Decision = decision, TrustPublisher = trustPublisher };
            _backgroundTaskService.EnqueueTask(new FirewallTask(FirewallTaskType.ProcessPendingConnection, payload, $"Processing: {decision} {pending.FileName}"));
            PendingConnections.Remove(pending);

            if (decision == "Allow" || decision == "Block")
            {
                string action = $"{decision} ({pending.Direction})";
                FirewallActionsService.ParseActionString(action, out Actions parsedAction, out Directions parsedDirection);

                // Force svchost rules without services to be granular
                if (pending.FileName.Equals("svchost.exe", StringComparison.OrdinalIgnoreCase))
                {
                    var granularRule = new AdvancedRuleViewModel
                    {
                        Name = $"MFW - svchost.exe ({pending.ServiceName}) - {pending.RemoteAddress}:{pending.RemotePort}",
                        Description = $"Granular {decision} rule for svchost.exe to prevent blanket OS breakage.",
                        IsEnabled = true,
                        Grouping = MFWConstants.MainRuleGroup,
                        Status = decision,
                        Direction = parsedDirection,
                        Protocol = int.TryParse(pending.Protocol, out int proto) ? proto : 256,
                        ApplicationName = pending.AppPath,
                        ServiceName = string.IsNullOrEmpty(pending.ServiceName) ? "*" : pending.ServiceName,
                        RemotePorts = string.IsNullOrEmpty(pending.RemotePort) ? "*" : pending.RemotePort,
                        RemoteAddresses = string.IsNullOrEmpty(pending.RemoteAddress) ? "*" : pending.RemoteAddress,
                        LocalPorts = "*",
                        LocalAddresses = "*",
                        Profiles = "All",
                        Type = RuleType.Advanced,
                        InterfaceTypes = "All"
                    };
                    CreateAdvancedRule(granularRule, "All", "");
                    return; // Exit early so we dont' make blanket rule
                }

                var newAggregatedRule = CreateStandardProgramRule(pending.FileName, pending.AppPath, parsedDirection, parsedAction);
                AddRuleAndRefresh(newAggregatedRule);
            }

            DashboardActionProcessed?.Invoke(pending);
        }

        public bool IsBlockAllTrafficEnabled() => _actionsService.IsBlockAllTrafficEnabled();

        /// <summary>Flips Block All Traffic from its live state. Returns the resulting state.</summary>
        public bool ToggleBlockAllTraffic()
        {
            bool target = !_actionsService.IsBlockAllTrafficEnabled();
            _actionsService.SetBlockAllTraffic(target);
            return _actionsService.IsBlockAllTrafficActive;
        }

        public bool ToggleLockdownMode()
        {
            // Windows' network status before the change, to notice Lockdown cutting Internet off.
            NetworkConnectivity before = IsLockedDown ? NetworkConnectivity.Unknown : ReadConnectivitySafely();

            if (!_actionsService.ToggleLockdown())
            {
                return false;
            }

            if (IsLockedDown)
            {
                _eventListenerService.EnableAuditing();
                _eventListenerService.Start();
                StartLockdownHealthCheck(before);
            }
            else
            {
                _eventListenerService.Stop();

                // Clear pending notifications when unlocked
                if (_uiContext != null)
                {
                    _uiContext.Post(_ => PendingConnections.Clear(), null);
                }
                else
                {
                    PendingConnections.Clear();
                }
            }

            return true;
        }

        /// <summary>
        /// Checks in the background that the Lockdown system rules are live and that Windows did
        /// not lose Internet access; raises <see cref="LockdownHealthProblem"/> if either fails.
        /// Pass <see cref="NetworkConnectivity.Unknown"/> to check the rules only (e.g. at startup).
        /// </summary>
        public void StartLockdownHealthCheck(NetworkConnectivity before)
        {
            var cts = new CancellationTokenSource();
            Interlocked.Exchange(ref _lockdownHealthCts, cts)?.Cancel();
            _ = RunLockdownHealthCheckAsync(before, cts.Token);
        }

        internal async Task<LockdownHealthReport?> RunLockdownHealthCheckAsync(NetworkConnectivity before, CancellationToken token)
        {
            try
            {
                var report = await LockdownHealthCheck.RunAsync(
                    before,
                    _actionsService.FindInactiveLockdownRules,
                    ConnectivityReader,
                    LockdownHealthDelay,
                    () => IsLockedDown,
                    token).ConfigureAwait(false);

                if (report != null)
                {
                    if (_uiContext != null)
                    {
                        _uiContext.Post(_ => LockdownHealthProblem?.Invoke(report), null);
                    }
                    else
                    {
                        LockdownHealthProblem?.Invoke(report);
                    }
                }

                return report;
            }
            catch (OperationCanceledException)
            {
                return null;
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.Runtime.InteropServices.COMException)
            {
                _activityLogger.LogException("LockdownHealthCheck", ex);
                return null;
            }
        }

        private NetworkConnectivity ReadConnectivitySafely()
        {
            try
            {
                return ConnectivityReader.Read();
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.Runtime.InteropServices.COMException)
            {
                return NetworkConnectivity.Unknown;
            }
        }

        public void ProcessTemporaryDashboardAction(PendingConnectionViewModel pending, string decision, TimeSpan duration)
        {
            _eventListenerService.SnoozeNotificationsForApp(pending.AppPath, duration);
            _eventListenerService.ClearPendingNotification(pending.AppPath, pending.Direction);

            var payload = new ProcessPendingConnectionPayload { PendingConnection = pending, Decision = decision, Duration = duration };
            _backgroundTaskService.EnqueueTask(new FirewallTask(FirewallTaskType.ProcessPendingConnection, payload, $"Processing Temp: {pending.FileName}"));
            PendingConnections.Remove(pending);
            DashboardActionProcessed?.Invoke(pending);
        }

        public async Task ScanForSystemChangesAsync(CancellationToken token, IProgress<int>? progress = null)
        {
            var incrementalChanges = await Task.Run(() => _firewallSentryService.CheckForChanges(progress, token), token);
            if (token.IsCancellationRequested)
            {
                return;
            }

            if (incrementalChanges.Count == 0)
            {
                return; // Nothing to update
            }

            var knownState = _snapshotService.LoadSnapshot();
            bool isFirstInitialization = knownState.Count == 0 && !_snapshotService.SnapshotExists();

            foreach (var change in incrementalChanges)
            {
                bool isFresh = change.Name != null && !knownState.Contains(change.Name);

                // Helper to identify Microsoft/OS rules 
                bool isWindowsRule = (change.Grouping?.StartsWith('@') == true) ||
                                     (change.Name?.StartsWith('@') == true) ||
                                     (change.Name?.StartsWith("ms-resource:", StringComparison.OrdinalIgnoreCase) == true) ||
                                     string.Equals(change.ApplicationName, "System", StringComparison.OrdinalIgnoreCase) ||
                                     (change.Publisher?.Contains("Microsoft", StringComparison.OrdinalIgnoreCase) == true) ||
                                     (change.ApplicationName?.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows), StringComparison.OrdinalIgnoreCase) == true);

                if (change.Type == ChangeType.New && isFresh && !isFirstInitialization)
                {
                    if (isWindowsRule)
                    {
                        bool isAllowRule = string.Equals(change.Rule.Status, "Allow", StringComparison.OrdinalIgnoreCase);

                        // log rules
                        if (change.Rule.IsEnabled)
                        {
                            change.Intervention = isAllowRule ? "OS Allowed Rule (Retained)" : "OS Block Rule (Retained)";
                        }
                        else
                        {
                            change.Intervention = "Disabled (OS)";
                        }
                    }
                    else
                    {
                        // It's a Third-Party Rule
                        if (change.Rule.IsEnabled)
                        {
                            var payload = new ForeignRuleChangePayload { Change = change, Acknowledge = false };
                            _backgroundTaskService.EnqueueTask(new FirewallTask(FirewallTaskType.DisableForeignRule, payload, $"Blocking Third-Party Rule: {change.Name}"));
                            change.Rule.IsEnabled = false;
                            change.Intervention = "Blocked (Pending Review)";
                        }
                        else if (!change.Rule.IsEnabled)
                        {
                            change.Intervention = "Blocked (Pending Review)";
                        }

                        // Trigger popup
                        RulePopupRequired?.Invoke(change);
                    }
                }
                else if (change.Type == ChangeType.New)
                {
                    // Restore historical intervention context on app restart
                    if (isWindowsRule)
                    {
                        bool isAllowRule = string.Equals(change.Rule.Status, "Allow", StringComparison.OrdinalIgnoreCase);

                        // We no longer auto-disable any OS rules (Allow or Block).
                        // Just retain and log them to prevent breaking OS features/VPNs.
                        if (change.Rule.IsEnabled)
                        {
                            change.Intervention = isAllowRule ? "OS Allowed Rule (Retained)" : "OS Block Rule (Retained)";
                        }
                        else
                        {
                            change.Intervention = "Disabled (OS)";
                        }
                    }
                    else
                    {
                        change.Intervention = change.Rule.IsEnabled ? "User Allowed" : "User Blocked";
                    }
                }
            }

            // Update ui list
            foreach (var change in incrementalChanges)
            {
                if (change.Type == ChangeType.Deleted)
                {
                    SystemChanges.RemoveAll(c => c.Name == change.Name);
                }
                else
                {
                    // Preserve previous Intervention state if it's a modification
                    if (change.Type == ChangeType.Modified)
                    {
                        var existingRule = SystemChanges.FirstOrDefault(c => c.Name == change.Name);
                        if (existingRule != null && string.IsNullOrEmpty(change.Intervention))
                        {
                            change.Intervention = existingRule.Intervention;
                        }
                    }

                    // Add updated object
                    SystemChanges.RemoveAll(c => c.Name == change.Name);
                    SystemChanges.Add(change);
                }
            }

            var currentRuleNames = SystemChanges.Select(c => c.Name).ToList();
            _snapshotService.SaveSnapshot(currentRuleNames);

            SystemChangesUpdated?.Invoke();
        }

        public async Task RebuildBaselineAsync()
        {
            _snapshotService.DeleteSnapshot();
            _firewallSentryService.ResetBaseline();
            SystemChanges.Clear();
            await ScanForSystemChangesAsync(CancellationToken.None);
        }

        public void EnableForeignRule(FirewallRuleChange change)
        {
            if (change.Rule?.Name is not null)
            {
                var payload = new ForeignRuleChangePayload { Change = change, Acknowledge = false };
                _backgroundTaskService.EnqueueTask(new FirewallTask(FirewallTaskType.EnableForeignRule, payload, $"Enabling rule: {change.Name}"));

                change.Rule.IsEnabled = true;
                change.Intervention = "User Allowed (Popup)";
                SystemChangesUpdated?.Invoke();
            }
        }

        public void DisableForeignRule(FirewallRuleChange change)
        {
            if (change.Rule?.Name is not null)
            {
                var payload = new ForeignRuleChangePayload { Change = change, Acknowledge = false };
                _backgroundTaskService.EnqueueTask(new FirewallTask(FirewallTaskType.DisableForeignRule, payload, $"Disabling rule: {change.Name}"));

                change.Rule.IsEnabled = false;
                change.Intervention = "User Blocked (Popup)";
                SystemChangesUpdated?.Invoke();
            }
        }

        public void DeleteForeignRule(FirewallRuleChange change)
        {
            if (change.Rule?.Name is not null)
            {
                var payload = new ForeignRuleChangePayload { Change = change };
                _backgroundTaskService.EnqueueTask(new FirewallTask(FirewallTaskType.DeleteForeignRule, payload, $"Deleting rule: {change.Name}"));
                SystemChanges.Remove(change);
                SystemChangesUpdated?.Invoke();
            }
        }

        public void ApplyRuleChange(AggregatedRuleViewModel item, string action)
        {
            var firstRule = item.UnderlyingRules.FirstOrDefault();
            if (firstRule == null)
            {
                return;
            }

            switch (firstRule.Type)
            {
                case RuleType.Program:
                    var appPayload = new ApplyApplicationRulePayload { AppPaths = [firstRule.ApplicationName], Action = action };
                    _backgroundTaskService.EnqueueTask(new FirewallTask(FirewallTaskType.ApplyApplicationRule, appPayload, $"Applying: {action} to {item.Name}"));
                    break;
                case RuleType.Service:
                    var servicePayload = new ApplyServiceRulePayload { ServiceName = firstRule.ServiceName, Action = action };
                    _backgroundTaskService.EnqueueTask(new FirewallTask(FirewallTaskType.ApplyServiceRule, servicePayload, $"Applying: {action} to Service {item.Name}"));
                    break;
                case RuleType.UWP:
                    string pfn = string.Empty;

                    // Check if it's MFW-created UWP rule 
                    if (firstRule.Description != null && firstRule.Description.Contains(MFWConstants.UwpDescriptionPrefix))
                    {
                        pfn = firstRule.Description.Replace(MFWConstants.UwpDescriptionPrefix, "");
                    }
                    else
                    {
                        // Match from the cached UWP apps list by Name
                        var uwpApps = _dataService.LoadUwpAppsFromCache();
                        var matchingUwp = uwpApps.FirstOrDefault(u => string.Equals(u.Name, item.Name, StringComparison.OrdinalIgnoreCase));

                        if (matchingUwp != null)
                        {
                            pfn = matchingUwp.PackageFamilyName;
                        }
                        else
                        {
                            // Fallback, use the raw ApplicationName
                            pfn = firstRule.ApplicationName ?? string.Empty;
                        }
                    }

                    if (!string.IsNullOrEmpty(pfn))
                    {
                        var uwpApp = new UwpApp { Name = item.Name, PackageFamilyName = pfn };
                        var uwpPayload = new ApplyUwpRulePayload { UwpApps = [uwpApp], Action = action };
                        _backgroundTaskService.EnqueueTask(new FirewallTask(FirewallTaskType.ApplyUwpRule, uwpPayload, $"Applying: {action} to UWP {item.Name}"));
                    }
                    break;
            }

            FirewallActionsService.ParseActionString(action, out Actions parsedAction, out Directions parsedDirection);
            var ruleToUpdate = AllAggregatedRules.FirstOrDefault(r => r == item);
            if (ruleToUpdate != null)
            {
                if (parsedDirection.HasFlag(Directions.Incoming))
                {
                    ruleToUpdate.InboundStatus = parsedAction.ToString();
                }

                if (parsedDirection.HasFlag(Directions.Outgoing))
                {
                    ruleToUpdate.OutboundStatus = parsedAction.ToString();
                }
            }
            RulesListUpdated?.Invoke();
        }

        public void DeleteRules(List<AggregatedRuleViewModel> rulesToDelete)
        {
            var wildcardRulesToDelete = rulesToDelete
                .Where(i => i.Type == RuleType.Wildcard && i.WildcardDefinition != null)
                .Select(i => i.WildcardDefinition!)
                .ToList();
            var standardRuleNamesToDelete = rulesToDelete
                .Where(i => i.Type != RuleType.Wildcard)
                .SelectMany(i => i.UnderlyingRules.Select(r => r.Name))
                .ToList();
            foreach (var wildcardRule in wildcardRulesToDelete)
            {
                var payload = new DeleteWildcardRulePayload { Wildcard = wildcardRule };
                _backgroundTaskService.EnqueueTask(new FirewallTask(FirewallTaskType.DeleteWildcardRules, payload, "Deleting wildcard rule..."));
                _wildcardRuleService.RemoveRule(wildcardRule);
            }

            if (standardRuleNamesToDelete.Count > 0)
            {
                var payload = new DeleteRulesPayload { RuleIdentifiers = standardRuleNamesToDelete };
                _backgroundTaskService.EnqueueTask(new FirewallTask(FirewallTaskType.DeleteAdvancedRules, payload, $"Deleting {standardRuleNamesToDelete.Count} rules..."));
            }

            AllAggregatedRules.RemoveAll(rulesToDelete.Contains);
        }

        public static AggregatedRuleViewModel CreateAggregatedRuleFromAdvancedRule(AdvancedRuleViewModel advancedRule)
        {
            return new AggregatedRuleViewModel
            {
                Name = advancedRule.Name,
                ApplicationName = advancedRule.ApplicationName,
                ServiceName = advancedRule.ServiceName,
                Description = advancedRule.Description,
                Grouping = advancedRule.Grouping,
                IsEnabled = advancedRule.IsEnabled,
                InboundStatus = advancedRule.Direction.HasFlag(Directions.Incoming) ? advancedRule.Status : "N/A",
                OutboundStatus = advancedRule.Direction.HasFlag(Directions.Outgoing) ? advancedRule.Status : "N/A",
                ProtocolName = advancedRule.ProtocolName,
                LocalPorts = advancedRule.LocalPorts,
                RemotePorts = advancedRule.RemotePorts,
                LocalAddresses = advancedRule.LocalAddresses,
                RemoteAddresses = advancedRule.RemoteAddresses,
                Profiles = advancedRule.Profiles,
                Type = advancedRule.Type,
                UnderlyingRules = [advancedRule]
            };
        }

        private static AggregatedRuleViewModel CreateStandardProgramRule(string name, string appPath, Directions direction, Actions action)
        {
            // MFW prefix to prevent Windows from deleting the rule.
            string safeName = name.StartsWith("MFW - ", StringComparison.OrdinalIgnoreCase) ? name : $"MFW - {name}";

            return new AggregatedRuleViewModel
            {
                Name = safeName,
                ApplicationName = appPath,
                InboundStatus = direction.HasFlag(Directions.Incoming) ? action.ToString() : "N/A",
                OutboundStatus = direction.HasFlag(Directions.Outgoing) ? action.ToString() : "N/A",
                Type = RuleType.Program,
                IsEnabled = true,
                Grouping = MFWConstants.MainRuleGroup,
                Profiles = "All",
                ProtocolName = "Any",
                LocalPorts = "Any",
                RemotePorts = "Any",
                LocalAddresses = "Any",
                RemoteAddresses = "Any",
                InterfaceTypes = "All",
                Description = "N/A",
                ServiceName = "N/A"
            };
        }

        public void CreateAdvancedRule(AdvancedRuleViewModel vm, string interfaceTypes, string icmpTypesAndCodes)
        {
            _ruleCommandCoordinator.EnqueueCreateAdvancedRule(vm, interfaceTypes, icmpTypesAndCodes);

            var newAggregatedRule = CreateAggregatedRuleFromAdvancedRule(vm);
            AddRuleAndRefresh(newAggregatedRule);
        }

        public void CreateProgramRule(string appPath, string action)
        {
            if (!string.IsNullOrEmpty(appPath))
            {
                _eventListenerService.SnoozeNotificationsForApp(appPath, TimeSpan.FromSeconds(5));
            }

            FirewallActionsService.ParseActionString(action, out Actions parsedAction, out Directions parsedDirection);

            var newAggregatedRule = CreateStandardProgramRule(Path.GetFileName(appPath), appPath, parsedDirection, parsedAction);
            AddRuleAndRefresh(newAggregatedRule);

            _ruleCommandCoordinator.EnqueueApplyApplicationRule(appPath, action);
        }

        private void OnBackgroundStatusChanged(string text)
        {
            StatusTextChanged?.Invoke(text);
        }

        private void OnRuleSetChanged()
        {
            ClearRulesCache();
            if (!_appSettings.AlertOnForeignRules)
            {
                return;
            }

            try { _sentryRefreshDebounceTimer?.Change(1000, Timeout.Infinite); }
            catch (ObjectDisposedException) { } // timer disposed during shutdown
        }

        private void DebouncedSentryRefresh(object? state)
        {
            // SystemChanges and the snapshot file are only ever touched from the UI
            // thread. This runs on a threadpool timer, so start the scan on the UI
            // context — the post-await continuation then stays there instead of
            // mutating the shared list concurrently with UI readers.
            if (_uiContext != null)
            {
                _uiContext.Post(_ => _ = RunSentryRefreshAsync(), null);
            }
            else
            {
                _ = RunSentryRefreshAsync();
            }
        }

        private async Task RunSentryRefreshAsync()
        {
            try
            {
                _activityLogger.LogDebug("Sentry: Debounce timer elapsed. Checking for foreign rules.");
                await ScanForSystemChangesAsync(CancellationToken.None);
            }
            catch (Exception ex)
            {
                _activityLogger.LogException("Error during sentry refresh", ex);
            }
        }

        internal void RecordBlockedAttempt(PendingConnectionViewModel pending)
        {
            static bool Same(string? left, string? right) =>
                string.Equals(left ?? string.Empty, right ?? string.Empty, StringComparison.OrdinalIgnoreCase);

            bool alreadyReported = ReportedBlockedAttempts.Any(attempt =>
                Same(attempt.Protocol, pending.Protocol) &&
                Same(attempt.ServiceName, pending.ServiceName) &&
                Same(attempt.AppPath, pending.AppPath) &&
                Same(attempt.Direction, pending.Direction) &&
                Same(attempt.RemoteAddress, pending.RemoteAddress) &&
                Same(attempt.RemotePort, pending.RemotePort));
            if (alreadyReported)
            {
                return;
            }

            while (ReportedBlockedAttempts.Count >= MaxReportedBlockedAttempts)
            {
                ReportedBlockedAttempts.RemoveAt(0);
            }

            ReportedBlockedAttempts.Add(pending);
        }

        private void OnPendingConnectionDetected(PendingConnectionViewModel pending)
        {
            void processDetection()
            {
                RecordBlockedAttempt(pending);

                bool alreadyPending = PendingConnections.Any(p => p.AppPath.Equals(pending.AppPath, StringComparison.OrdinalIgnoreCase) && p.Direction.Equals(pending.Direction, StringComparison.OrdinalIgnoreCase));
                if (alreadyPending)
                {
                    _activityLogger.LogDebug($"Ignoring duplicate pending connection for {pending.AppPath} (already in dashboard list)");
                    return;
                }

                AddPendingConnection(pending);
                if (_appSettings.IsPopupsEnabled)
                {
                    PopupRequired?.Invoke(pending);
                }
            }

            if (_uiContext != null)
            {
                _uiContext.Post(_ => processDetection(), null);
            }
            else
            {
                processDetection();
            }
        }

        public void ProcessSpecificAllow(PendingConnectionViewModel pending)
        {
            _eventListenerService.SnoozeNotificationsForApp(pending.AppPath, TimeSpan.FromSeconds(5));
            _eventListenerService.ClearPendingNotification(pending.AppPath, pending.Direction);
            PendingConnections.Remove(pending);

            var vm = new AdvancedRuleViewModel
            {
                // MFW prefix to protect against OS overwrites
                Name = $"MFW - {pending.FileName} - {pending.RemoteAddress}:{pending.RemotePort}",
                Description = "Granular rule created by Minimal Firewall popup.",
                IsEnabled = true,
                Grouping = MFWConstants.MainRuleGroup,
                Status = "Allow",
                Direction = pending.Direction.Equals("Incoming", StringComparison.OrdinalIgnoreCase)?
                    Directions.Incoming : Directions.Outgoing, 
                Protocol = int.TryParse(pending.Protocol, out int proto)?
                    proto: 256, 
                ApplicationName = pending.AppPath,
                RemotePorts = pending.RemotePort,
                RemoteAddresses = pending.RemoteAddress,
                LocalPorts = "*",
                LocalAddresses = "*",
                Profiles = "All",
                Type = RuleType.Advanced,
                InterfaceTypes = "All"
            };

         var advPayload = new CreateAdvancedRulePayload { ViewModel = vm, InterfaceTypes = "All", IcmpTypesAndCodes = "" }; 
         _backgroundTaskService.EnqueueTask(new FirewallTask(FirewallTaskType.CreateAdvancedRule, advPayload, $"Creating rule for {pending.FileName}"));

            var newAggregatedRule = CreateAggregatedRuleFromAdvancedRule(vm);
            AddRuleAndRefresh(newAggregatedRule);

            DashboardActionProcessed?.Invoke(pending);
        }

        public void CreateWildcardRule(PendingConnectionViewModel pending, WildcardRule newRule)
        {
            _eventListenerService.SnoozeNotificationsForApp(pending.AppPath, TimeSpan.FromSeconds(10));
            _eventListenerService.ClearPendingNotification(pending.AppPath, pending.Direction);

            _backgroundTaskService.EnqueueTask(new FirewallTask(FirewallTaskType.AddWildcardRule, newRule, "Saving wildcard definition..."));

            // Create the rules for this app from the wildcard itself, so they carry its tag and are
            // removed with it, instead of a separate per-app rule (upstream).
            var payload = new ApplyWildcardMatchPayload
            {
                AppPath = pending.AppPath,
                ServiceName = pending.ServiceName,
                Rule = newRule
            };
            _backgroundTaskService.EnqueueTask(new FirewallTask(FirewallTaskType.ApplyWildcardMatch, payload, "Applying wildcard match..."));

            PendingConnections.Remove(pending);
        }

        public async Task CleanUpOrphanedRulesAsync()
        {
            using var statusForm = new StatusForm("Scanning for orphaned rules...", _appSettings);
            statusForm.Show(Form.ActiveForm);
            var progress = new Progress<int>(p => statusForm.UpdateProgress(p));
            var cts = new CancellationTokenSource();
            statusForm.FormClosing += (s, e) =>
            {
                if (e.CloseReason == CloseReason.UserClosing)
                {
                    cts.Cancel();
                }
            };
            try
            {
                var deletedRules = await _actionsService.CleanUpOrphanedRulesAsync(cts.Token, progress);
                if (!cts.IsCancellationRequested)
                {
                    // Upstream #222: also remove MFW rules that exist more than once with identical settings.
                    int deletedDuplicates = await Task.Run(() => _actionsService.DeleteExactDuplicateRules());
                    statusForm.Close();
                    Messenger.MessageBox(
                        $"{deletedRules.Count} orphaned rule(s) found and deleted.\r\n" +
                        $"{deletedDuplicates} exact duplicate rule(s) deleted.",
                        "Cleanup Complete",
                        MessageBoxButtons.OK,
                        MsgIcon.None);
                    ClearRulesCache();
                }
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception ex)
            {
                _activityLogger.LogException("CleanUpOrphanedRulesAsync", ex);
                if (!statusForm.IsDisposed)
                {
                    statusForm.Close();
                }
                Messenger.MessageBox(
                    "An error occurred during the cleanup process. Please check the debug log for details.",
                    "Cleanup Error",
                    MessageBoxButtons.OK,
                    MsgIcon.Error);
            }
        }

        public void Dispose()
        {
            // Unsubscribe before disposing timers. Test-mode instances intentionally
            // omit background collaborators and therefore have nothing to unsubscribe.
            if (_firewallSentryService != null)
            {
                _firewallSentryService.RuleSetChanged -= OnRuleSetChanged;
            }

            if (_eventListenerService != null)
            {
                _eventListenerService.PendingConnectionDetected -= OnPendingConnectionDetected;
            }

            if (_backgroundTaskService != null)
            {
                _backgroundTaskService.StatusChanged -= OnBackgroundStatusChanged;
            }

            _sentryRefreshDebounceTimer?.Dispose();
            _dnsRefreshTimer?.Dispose();
            GC.SuppressFinalize(this);
        }
    }
}
