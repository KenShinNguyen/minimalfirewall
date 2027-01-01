using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Xml;
using System.Collections.Concurrent;
using System.Threading;
using System.Threading.Channels;
using MinimalFirewall.TypedObjects;
using System.Collections.Generic;
using System.Net;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;
using System;

namespace MinimalFirewall
{
    public partial class FirewallEventListenerService : IDisposable
    {
        private const int BlockedConnectionEventId = 5157;
        private const string SecurityLogName = "Security";

        // WFP Raw Direction Codes (Culture Invariant)
        // 0 is always Inbound, 1 is always Outbound, regardless of Windows Language.
        // FWP_DIRECTION values (fwptypes.h) are culture-invariant: 0 = outbound, 1 = inbound.
        private const int FwpDirectionOutbound = 0;
        private const int FwpDirectionInbound = 1;

        private const string DirectionInboundCode = "%%14592";
        private const string DirectionOutboundCode = "%%14593";
        private const string DirectionInbound = "Incoming";
        private const string DirectionOutbound = "Outgoing";
        private readonly FirewallDataService _dataService;
        private readonly WildcardRuleService _wildcardRuleService;
        private readonly Func<bool> _isLockdownEnabled;
        private readonly AppSettings _appSettings;
        private readonly PublisherWhitelistService _whitelistService;
        public BackgroundFirewallTaskService? BackgroundTaskService { get; set; }
        private readonly Action<string> _logAction;

        private readonly ConcurrentDictionary<string, DateTime> _snoozedApps = new(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, bool> _pendingNotifications = new(StringComparer.OrdinalIgnoreCase);

        private EventLogWatcher? _eventWatcher;
        private readonly string _currentAssemblyName;

        // Event 5157 fires for nearly every blocked packet while lockdown is active. Handing each
        // one to Task.Run lets a burst spawn an unbounded number of thread-pool tasks before the
        // de-duplication inside ProcessFirewallBlockEventAsync ever gets a chance to collapse them.
        // A bounded queue with a single consumer caps that work instead.
        private const int EventQueueCapacity = 256;
        private Channel<FirewallBlockEventData>? _eventQueue;
        private CancellationTokenSource? _processingCts;
        private long _droppedEventCount;

        private readonly record struct FirewallBlockEventData(string Xml, int? RawDirectionCode);

        public FirewallActionsService? ActionsService { get; set; }
        public event Action<PendingConnectionViewModel>? PendingConnectionDetected;

        /// <summary>
        /// Raised when the listener cannot start, typically because the Security log is not
        /// readable without elevation. The service reports the condition and the UI layer decides
        /// how to surface it, so this class stays testable without a message pump.
        /// </summary>
        public event Action<string>? StartupFailed;

        public FirewallEventListenerService(
            FirewallDataService dataService,
            WildcardRuleService wildcardRuleService,
            Func<bool> isLockdownEnabled,
            Action<string> logAction,
            AppSettings appSettings,
            PublisherWhitelistService whitelistService)
        {
            _dataService = dataService;
            _wildcardRuleService = wildcardRuleService;
            _isLockdownEnabled = isLockdownEnabled;
            _logAction = logAction;
            _appSettings = appSettings;
            _whitelistService = whitelistService;

            _currentAssemblyName = System.Reflection.Assembly.GetExecutingAssembly().GetName().Name ?? "MinimalFirewall";
        }

        public void Start()
        {
            if (_eventWatcher != null)
            {
                // Defensive: a live watcher with no consumer would silently discard every event.
                if (_eventQueue == null)
                {
                    StartProcessingLoop();
                }

                if (!_eventWatcher.Enabled)
                {
                    _eventWatcher.Enabled = true;
                    _logAction("[EventListener] Event watcher re-enabled.");
                }
                return;
            }


            try
            {
                var query = new EventLogQuery(SecurityLogName, PathType.LogName, $"*[System[(EventID={BlockedConnectionEventId})]]");
                _eventWatcher = new EventLogWatcher(query);
                _eventWatcher.EventRecordWritten += OnEventRecordWritten;

                StartProcessingLoop();

                _eventWatcher.Enabled = true;
                _logAction($"[EventListener] Event watcher started successfully (Listening for {BlockedConnectionEventId}).");
            }
            catch (EventLogException ex)
            {
                _logAction($"[EventListener ERROR] Permission denied reading Security log: {ex.Message}");

                // Unwind whatever was already started so a later retry begins from a clean state.
                StopProcessingLoop();
                if (_eventWatcher != null)
                {
                    _eventWatcher.EventRecordWritten -= OnEventRecordWritten;
                    _eventWatcher.Dispose();
                    _eventWatcher = null;
                }

                StartupFailed?.Invoke("Could not start the firewall event listener, so blocked connections will not be reported.\n\nPlease run Minimal Firewall as Administrator.");
            }
        }

        public void Stop()
        {
            if (_eventWatcher != null)
            {
                _eventWatcher.Enabled = false;
                _eventWatcher.EventRecordWritten -= OnEventRecordWritten;
                _eventWatcher.Dispose();
                _eventWatcher = null;
                _logAction("[EventListener] Event watcher stopped and disposed.");
            }

            StopProcessingLoop();

            // Release all locks so the next lockdown session is clean
            _pendingNotifications.Clear();
            DisableWfpAuditing();
        }

        public void EnableAuditing()
        {
            EnsureWfpAuditingEnabled();
        }

        public void DisableAuditing()
        {
            DisableWfpAuditing();
        }


        private void OnEventRecordWritten(object? sender, EventRecordWrittenEventArgs e)
        {
            if (e.EventRecord == null)
            {
                return;
            }

            try
            {
                // The record wraps an unmanaged event-log handle and 5157 fires for
                // nearly every blocked packet in lockdown mode — dispose it here;
                // everything the async processing needs is extracted first.
                using var record = e.EventRecord;
                string xmlContent = record.ToXml();

                // Culture-Invariant - Extract raw Direction integer from properties
                int? rawDirectionCode = null;
                if (record.Properties != null && record.Properties.Count > 2)
                {
                    try
                    {
                        if (record.Properties[2].Value != null)
                        {
                            rawDirectionCode = Convert.ToInt32(record.Properties[2].Value);
                        }
                    }
                    catch { /* Ignore cast errors, fall back to XML parsing */ }
                }

                Channel<FirewallBlockEventData>? queue = _eventQueue;
                if (queue == null)
                {
                    return;
                }

                if (!queue.Writer.TryWrite(new FirewallBlockEventData(xmlContent, rawDirectionCode)))
                {
                    // Queue is full. Under a burst the overflow is overwhelmingly repeats of
                    // connections already queued, so dropping is preferable to unbounded growth.
                    long dropped = Interlocked.Increment(ref _droppedEventCount);
                    if (dropped == 1 || dropped % 100 == 0)
                    {
                        _logAction($"[EventListener] Event queue full - dropped {dropped} blocked-connection event(s) during a burst.");
                    }
                }
            }
            catch (EventLogException) { /* Ignore log read errors */ }
        }

        private void StartProcessingLoop()
        {
            StopProcessingLoop();

            _processingCts = new CancellationTokenSource();
            _eventQueue = Channel.CreateBounded<FirewallBlockEventData>(
                new BoundedChannelOptions(EventQueueCapacity)
                {
                    // Wait mode combined with TryWrite (never WriteAsync) gives a non-blocking
                    // write that reports the overflow: TryWrite returns false instead of silently
                    // discarding, which the Drop* modes do. That keeps the drop counter honest.
                    FullMode = BoundedChannelFullMode.Wait,
                    SingleReader = true,
                    SingleWriter = false
                });
            Interlocked.Exchange(ref _droppedEventCount, 0);

            ChannelReader<FirewallBlockEventData> reader = _eventQueue.Reader;
            CancellationToken token = _processingCts.Token;
            _ = Task.Run(() => ConsumeEventsAsync(reader, token));
        }

        private async Task ConsumeEventsAsync(ChannelReader<FirewallBlockEventData> reader, CancellationToken token)
        {
            try
            {
                await foreach (FirewallBlockEventData blockEvent in reader.ReadAllAsync(token).ConfigureAwait(false))
                {
                    try
                    {
                        await ProcessFirewallBlockEventAsync(blockEvent.Xml, blockEvent.RawDirectionCode).ConfigureAwait(false);
                    }
                    catch (Exception ex)
                    {
                        // A single malformed or racing event must not tear down the consumer.
                        _logAction($"[EventListener ERROR] Failed to process a blocked-connection event: {ex.Message}");
                    }
                }
            }
            catch (OperationCanceledException)
            {
                // Normal shutdown path.
            }
        }

        private void StopProcessingLoop()
        {
            // Signal completion and cancellation, but never block here: Stop() runs on the UI
            // thread and an in-flight event can be marshalling a notification back to it.
            _eventQueue?.Writer.TryComplete();
            _eventQueue = null;

            CancellationTokenSource? cts = _processingCts;
            _processingCts = null;

            if (cts != null)
            {
                try
                {
                    cts.Cancel();
                }
                catch (ObjectDisposedException)
                {
                    // Already torn down.
                }

                // Deliberately not disposed here: the consumer may still be unwinding through a
                // registration on this token, and disposing underneath it races. The source holds
                // no timer or unmanaged handle, so letting it be collected is safe.
            }
        }

        private async Task ProcessFirewallBlockEventAsync(string xmlContent, int? rawDirectionCode)
        {
            string appPath = string.Empty;
            string direction = string.Empty;

            try
            {
                string rawAppPath = GetValueFromXml(xmlContent, "Application");
                string layerId = GetValueFromXml(xmlContent, "LayerRTID");

                // Upstream hardening: prefer the event's explicit Direction field, then the
                // culture-invariant FWP_DIRECTION value, then the WFP layer.
                direction = ParseDirection(GetValueFromXml(xmlContent, "Direction"));

                if (direction is not (DirectionInbound or DirectionOutbound) && rawDirectionCode.HasValue)
                {
                    direction = ParseDirectionFromCode(rawDirectionCode.Value);
                }

                if (direction is not (DirectionInbound or DirectionOutbound))
                {
                    direction = layerId switch
                    {
                        "44" or "46" => DirectionInbound,
                        "48" or "50" => DirectionOutbound,
                        _ => "Unknown"
                    };
                }

                // A popup for an unknown direction would create a rule for the wrong direction.
                if (direction is not (DirectionInbound or DirectionOutbound))
                {
                    AppLog.Report($"[EventListener] Suppressed 5157 event: direction unknown (layer '{layerId}').");
                    return;
                }

                string sourceAddress = GetValueFromXml(xmlContent, "SourceAddress");
                string sourcePort = GetValueFromXml(xmlContent, "SourcePort");
                string destAddress = GetValueFromXml(xmlContent, "DestAddress");
                string destPort = GetValueFromXml(xmlContent, "DestPort");

                // Outbound: local = source, remote = destination. Inbound: the reverse.
                var endpoints = DeriveEndpoints(
                    direction,
                    sourceAddress,
                    sourcePort,
                    destAddress,
                    destPort,
                    legacyRemoteAddress: GetValueFromXml(xmlContent, "RemoteAddress"),
                    legacyRemotePort: GetValueFromXml(xmlContent, "RemotePort"));
                string remoteAddress = endpoints.RemoteAddress;
                string remotePort = endpoints.RemotePort;
                string protocol = GetValueFromXml(xmlContent, "Protocol");
                string filterId = GetValueFromXml(xmlContent, "FilterRTID");
                string xmlServiceName = GetValueFromXml(xmlContent, "ServiceName");
                string pidStr = GetValueFromXml(xmlContent, "ProcessID");

                // filter noise (e.g. broadcasts, multicasts)
                if (IsNetworkNoise(remoteAddress))
                {
                    return;
                }

                // ICMP handled by the kernel (e.g. a router pinging this PC over IPv6) is reported
                // as the System process. No application rule can be made for it, so a popup would
                // only come back on every packet.
                if (IsKernelIcmpEvent(rawAppPath, protocol))
                {
                    return;
                }

                string serviceName = (xmlServiceName == "N/A" || string.IsNullOrEmpty(xmlServiceName)) ?
                                     string.Empty : xmlServiceName;

                if (!string.IsNullOrEmpty(rawAppPath) && rawAppPath.Contains(_currentAssemblyName, StringComparison.OrdinalIgnoreCase))
                {
                    return;
                }

                appPath = ResolveAppPath(rawAppPath);

                // Filter system
                if (!IsValidAppPath(appPath))
                {
                    return;
                }

                string notificationKey = $"{appPath}|{direction}";
                if (!_pendingNotifications.TryAdd(notificationKey, true))
                {
                    return;
                }

                // Block All Traffic is a deliberate "everything off" switch: every connection is
                // blocked on purpose, so prompting for each one would only flood the user.
                if (ActionsService?.IsBlockAllTrafficActive == true)
                {
                    ClearPendingNotification(appPath, direction);
                    return;
                }

                // check if snoozed/locked down
                if (!ShouldProcessEvent(appPath))
                {
                    ClearPendingNotification(appPath, direction);
                    return;
                }

                serviceName = ResolveServiceName(appPath, serviceName, pidStr);

                // Don't ignore svchost without service
                if (Path.GetFileName(appPath).Equals("svchost.exe", StringComparison.OrdinalIgnoreCase) &&
                    string.IsNullOrEmpty(serviceName))
                {
                    serviceName = SharedServiceHost.UnknownService;
                }

                // Ignore Noisy Services
                if (IsNoisyService(serviceName))
                {
                    ClearPendingNotification(appPath, direction);
                    return;
                }

                var matchContext = new PendingConnectionViewModel
                {
                    ProcessId = pidStr,
                    AppPath = appPath,
                    Direction = direction,
                    ServiceName = serviceName,
                    Protocol = protocol,
                    RemoteAddress = remoteAddress,
                    RemotePort = remotePort,
                    LocalAddress = endpoints.LocalAddress,
                    LocalPort = endpoints.LocalPort,
                    FilterId = filterId,
                    LayerId = layerId
                };

                MfwRuleStatus existingRuleStatus = await _dataService.CheckMfwRuleStatusAsync(matchContext);
                if (existingRuleStatus == MfwRuleStatus.MfwBlock)
                {
                    ClearPendingNotification(appPath, direction);
                    return;
                }

                if (existingRuleStatus == MfwRuleStatus.MfwAllow)
                {
                    if (filterId == "0")
                    {
                        _dataService.InvalidateRuleCache();
                        SnoozeNotificationsForApp(appPath, TimeSpan.FromSeconds(10));
                    }
                    ClearPendingNotification(appPath, direction);
                    return;
                }

                // One more automatic Allow for the service would be ignored as well: only the user can decide.
                bool serviceRuleIgnored = existingRuleStatus == MfwRuleStatus.ServiceAllowIgnored;
                WildcardRule? wildcard = _wildcardRuleService.Match(appPath);
                if (serviceRuleIgnored && wildcard?.Action.StartsWith("Allow", StringComparison.OrdinalIgnoreCase) == true)
                {
                    wildcard = null;
                }

                if (wildcard != null)
                {
                    if (await TryApplyWildcardMatchAsync(appPath, serviceName, wildcard))
                    {
                        ClearPendingNotification(appPath, direction);
                        return;
                    }

                    // The rule does not exist, so the app stays blocked: show the connection.
                }
                else if (!serviceRuleIgnored && await CheckAutoAllowTrustedAsync(appPath, direction))
                {
                    ClearPendingNotification(appPath, direction);
                    return;
                }

                string commandLine = string.Empty;
                string parentPid = string.Empty;
                string parentName = string.Empty;
                string owner = string.Empty;

                if (!string.IsNullOrEmpty(pidStr) && pidStr != "0")
                {
                    var procDetails = SystemDiscoveryService.GetExtendedProcessDetailsByPID(pidStr);
                    commandLine = procDetails.CommandLine;
                    parentPid = procDetails.ParentProcessId;
                    parentName = procDetails.ParentProcessName;
                    owner = procDetails.ProcessOwner;
                }

                var pendingVm = new PendingConnectionViewModel
                {
                    ProcessId = pidStr,
                    CommandLine = commandLine,
                    ParentProcessId = parentPid,
                    ParentProcessName = parentName,
                    ProcessOwner = owner,
                    AppPath = appPath,
                    Direction = direction,
                    ServiceName = serviceName,
                    Protocol = protocol,
                    RemotePort = remotePort,
                    RemoteAddress = remoteAddress,
                    LocalPort = endpoints.LocalPort,
                    LocalAddress = endpoints.LocalAddress,
                    FilterId = filterId,
                    LayerId = layerId,
                    ServiceRuleIgnored = serviceRuleIgnored
                };

                PendingConnectionDetected?.Invoke(pendingVm);
            }
            catch (Exception ex)
            {
                _logAction($"[FATAL ERROR IN EVENT HANDLER] {ex.Message}");
                if (!string.IsNullOrEmpty(appPath) && !string.IsNullOrEmpty(direction))
                {
                    ClearPendingNotification(appPath, direction);
                }
            }
        }


        private string ResolveAppPath(string rawPath)
        {
            if (string.IsNullOrWhiteSpace(rawPath) || !rawPath.Contains('\\'))
            {
                return rawPath;
            }

            string finalPath = rawPath;
            try
            {
                string converted = PathResolver.ConvertDevicePathToDrivePath(rawPath);
                if (!string.IsNullOrEmpty(converted))
                {
                    finalPath = converted;
                }

                finalPath = PathResolver.NormalizePath(finalPath);
            }
            catch { /* Keep original on failure */ }
            return finalPath;
        }

        private bool IsValidAppPath(string path)
        {
            if (string.IsNullOrEmpty(path))
            {
                return false;
            }

            // Strucural filtering
            if (!path.Contains('\\') && !path.Equals("System", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            return true;
        }

        internal static readonly TimeSpan SvchostServiceCacheLifetime = TimeSpan.FromMinutes(1);
        private readonly System.Collections.Concurrent.ConcurrentDictionary<string, (string Services, DateTime ResolvedUtc)> _svchostServiceCache = new();

        private string ResolveServiceName(string appPath, string currentService, string pid)
        {
            if (!string.IsNullOrEmpty(currentService))
            {
                return currentService;
            }

            if (Path.GetFileName(appPath).Equals("svchost.exe", StringComparison.OrdinalIgnoreCase) &&
                !string.IsNullOrEmpty(pid) &&
                pid != "0")
            {
                // A shared svchost can produce dozens of blocked packets a second. Looking its
                // services up (and logging them) once per PID and minute is enough.
                DateTime now = DateTime.UtcNow;
                if (_svchostServiceCache.TryGetValue(pid, out var cached) && now - cached.ResolvedUtc < SvchostServiceCacheLifetime)
                {
                    return cached.Services;
                }

                string resolved = SystemDiscoveryService.GetServicesByPID(pid);
                _svchostServiceCache[pid] = (resolved, now);
                _logAction($"[EventListener] svchost.exe detected. PID: {pid}, Resolved: '{resolved}'");
                return resolved;
            }
            return string.Empty;
        }

        private bool IsNoisyService(string serviceName)
        {
            if (string.IsNullOrEmpty(serviceName))
            {
                return false;
            }

            // Do NOT ignore Dhcp or Dnscache. 
            return serviceName.Equals("Ssdpsrv", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// Handles a connection that matches a wildcard. Returns false when the user must decide
        /// instead: the wildcard may not be applied automatically, or its rules were not created.
        /// </summary>
        internal async Task<bool> TryApplyWildcardMatchAsync(string appPath, string serviceName, WildcardRule matchingRule)
        {
            if (!WildcardAction.TryParse(matchingRule.Action, out Actions action, out _)) return false;
            if (action == Actions.Allow)
            {
                // A wildcard that covers svchost must not open every service in the process: with
                // several (or unknown) services the user picks them in the popup instead.
                if (SharedServiceHost.IsServiceHost(appPath) &&
                    SharedServiceHost.ServicesForAutomaticRule(appPath, serviceName).Count == 0)
                {
                    _logAction($"[Wildcard] Not applying allow wildcard to shared svchost ({serviceName}); asking the user.");
                    return false;
                }

                if (BackgroundTaskService == null)
                {
                    _logAction($"[Wildcard] Cannot apply match because the background task service is unavailable: {appPath}");
                    return false;
                }

                // Firewall changes belong on the background queue, not the event listener thread.
                bool applied = await BackgroundTaskService.ApplyWildcardMatchAsync(
                    new ApplyWildcardMatchPayload { AppPath = appPath, ServiceName = serviceName, Rule = matchingRule });
                if (!applied)
                {
                    _logAction($"[Wildcard] Could not apply the match for {appPath}; asking the user.");
                    return false;
                }
            }

            // Events queued before the rule existed still arrive; do not raise popups for them.
            SnoozeNotificationsForApp(appPath, TimeSpan.FromSeconds(10));
            _logAction($"[EventListener] Suppressed popup: wildcard rule matches for {appPath}");
            return true;
        }

        private async Task<bool> CheckAutoAllowTrustedAsync(string appPath, string direction)
        {
            bool checkWhitelist = _appSettings.AutoAllowWhitelistedPublishers;
            bool checkOsTrust = _appSettings.AutoAllowSystemSignedApps;

            if (!checkWhitelist && !checkOsTrust)
            {
                return false;
            }

            // Auto-allow creates a rule for the whole program. For svchost (signed by Microsoft)
            // that would open every service it hosts, so svchost always goes to the popup.
            if (SharedServiceHost.IsServiceHost(appPath))
            {
                _logAction($"[AutoAllow] Skipped (shared service host): {appPath}");
                return false;
            }

            return await Task.Run(() =>
            {
                if (IsInExcludedFolder(appPath))
                {
                    _logAction($"[AutoAllow] Skipped (excluded folder): {appPath}");
                    return false;
                }

                if (!File.Exists(appPath))
                {
                    return false;
                }

                string? matchedPublisher = null;
                string? publisherName = null;
                string? trustedPublisherName = null;

                // Path 1: explicit user whitelist. Match the SHA-256 fingerprint of the
                // Authenticode signer certificate; display names and CNs are not identities.
                if (checkWhitelist &&
                    SignatureValidationService.TryGetTrustedSignerIdentity(appPath, out var signerIdentity)
                    && signerIdentity != null)
                {
                    publisherName = signerIdentity.DisplayName;
                    if (_whitelistService.IsCertificateTrusted(signerIdentity.Sha256Thumbprint))
                    {
                        matchedPublisher = signerIdentity.DisplayName;
                    }
                }

                // Path 2: OS-CA signature trust (gated by AutoAllowSystemSignedApps)
                if (matchedPublisher == null && checkOsTrust &&
                    SignatureValidationService.IsSignatureTrusted(appPath, out trustedPublisherName) &&
                    !string.IsNullOrEmpty(trustedPublisherName))
                {
                    matchedPublisher = trustedPublisherName;
                }

                if (matchedPublisher == null)
                {
                    _logAction($"[AutoAllow] Not trusted: {appPath} (publisher='{publisherName}', trustedPublisher='{trustedPublisherName}', whitelistCheck={checkWhitelist}, osTrustCheck={checkOsTrust})");
                    return false;
                }

                // Must have background task service to create the rule — don't suppress popup if we can't
                if (BackgroundTaskService == null)
                {
                    _logAction($"[AutoAllow] Cannot create rule (no BackgroundTaskService): {appPath}");
                    return false;
                }

                _logAction($"[AutoAllow] Auto-allowing '{matchedPublisher}': {appPath}");
                string allowAction = $"Allow ({direction})";
                var appPayload = new ApplyApplicationRulePayload
                {
                    AppPaths = [appPath],
                    Action = allowAction,
                    AutoAllowedPublisher = matchedPublisher
                };
                BackgroundTaskService.EnqueueTask(new FirewallTask(FirewallTaskType.ApplyApplicationRule, appPayload));
                return true;
            });
        }

        private bool IsInExcludedFolder(string appPath)
        {
            if (string.IsNullOrEmpty(appPath))
            {
                return false;
            }

            var excludedFolders = _appSettings.AutoAllowExclusions;
            if (excludedFolders == null || excludedFolders.Count == 0)
            {
                return false;
            }

            string? dir = Path.GetDirectoryName(appPath);
            if (dir == null)
            {
                return false;
            }

            foreach (var excludedFolder in excludedFolders)
            {
                if (string.IsNullOrEmpty(excludedFolder))
                {
                    continue;
                }

                try
                {
                    string resolved = Environment.ExpandEnvironmentVariables(excludedFolder).TrimEnd('\\') + "\\";
                    string normalizedDir = dir.TrimEnd('\\') + "\\";

                    if (normalizedDir.StartsWith(resolved, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
                catch (Exception ex)
                {
                    AppLog.Report($"[WARN] IsInExcludedFolder failed for excluded folder '{excludedFolder}': {ex.Message}");
                }
            }

            return false;
        }

        internal readonly record struct ConnectionEndpoints(
            string LocalAddress,
            string LocalPort,
            string RemoteAddress,
            string RemotePort);

        /// <summary>
        /// Maps the 5157 Source/Dest fields to local and remote endpoints from the direction
        /// (inbound: local = destination; otherwise local = source). The legacy
        /// RemoteAddress/RemotePort names are used only when the official fields are missing.
        /// </summary>
        internal static ConnectionEndpoints DeriveEndpoints(
            string direction,
            string sourceAddress,
            string sourcePort,
            string destAddress,
            string destPort,
            string legacyRemoteAddress,
            string legacyRemotePort)
        {
            bool inbound = direction == DirectionInbound;

            string localAddress = inbound ? destAddress : sourceAddress;
            string localPort = inbound ? destPort : sourcePort;
            string remoteAddress = inbound ? sourceAddress : destAddress;
            string remotePort = inbound ? sourcePort : destPort;

            if (string.IsNullOrEmpty(remoteAddress))
            {
                remoteAddress = legacyRemoteAddress;
            }

            if (string.IsNullOrEmpty(remotePort))
            {
                remotePort = legacyRemotePort;
            }

            return new ConnectionEndpoints(localAddress, localPort, remoteAddress, remotePort);
        }

        internal static bool IsKernelIcmpEvent(string? rawAppPath, string? protocol)
        {
            if (!string.Equals(rawAppPath?.Trim(), "System", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            string value = protocol?.Trim() ?? string.Empty;
            return value is "1" or "58" ||
                   value.Equals("ICMP", StringComparison.OrdinalIgnoreCase) ||
                   value.Equals("ICMPv4", StringComparison.OrdinalIgnoreCase) ||
                   value.Equals("ICMPv6", StringComparison.OrdinalIgnoreCase);
        }

        private bool IsNetworkNoise(string remoteIp)
        {
            if (string.IsNullOrEmpty(remoteIp))
            {
                return false;
            }

            // Filter out Broadcasts 
            if (remoteIp == "255.255.255.255")
            {
                return true;
            }

            // Filter out Multicasts
            if (remoteIp.StartsWith("224.") || remoteIp.StartsWith("239."))
            {
                return true;
            }

            // Filter out IPv6 Multicasts 
            if (remoteIp.StartsWith("ff", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            return false;
        }

        private void EnsureWfpAuditingEnabled()
        {
            try
            {
                AdminTaskService.SetAuditPolicy(enable: true);
            }
            catch (Exception ex)
            {
                _logAction($"[EventListener] Failed to set audit policy: {ex.Message}");
            }
        }

        private void DisableWfpAuditing()
        {
            try
            {
                AdminTaskService.SetAuditPolicy(enable: false);
                _logAction("[EventListener] Original WFP audit policy restored.");
            }
            catch (Exception ex)
            {
                _logAction($"[EventListener] Failed to restore audit policy: {ex.Message}");
            }
        }

        public void ClearPendingNotification(string appPath, string direction, string remoteAddress, string remotePort, string protocol)
        {
            if (string.IsNullOrEmpty(appPath) || string.IsNullOrEmpty(direction))
            {
                return;
            }

            string key = $"{appPath}|{direction}|{remoteAddress}|{remotePort}|{protocol}";
            _pendingNotifications.TryRemove(key, out _);
        }

        public void ClearPendingNotification(string appPath, string direction)
        {
            if (string.IsNullOrEmpty(appPath) || string.IsNullOrEmpty(direction))
            {
                return;
            }

            string broadKey = $"{appPath}|{direction}";
            _pendingNotifications.TryRemove(broadKey, out _);

            string keyPrefix = broadKey + "|";
            foreach (var key in _pendingNotifications.Keys)
            {
                if (key.StartsWith(keyPrefix, StringComparison.Ordinal))
                {
                    _pendingNotifications.TryRemove(key, out _);
                }
            }
        }

        public void SnoozeNotificationsForApp(string appPath, TimeSpan duration)
        {
            // "Until restart" is TimeSpan.MaxValue, which would overflow DateTime.
            DateTime now = DateTime.UtcNow;
            DateTime until = duration >= DateTime.MaxValue - now ? DateTime.MaxValue : now.Add(duration);

            // A short internal snooze must not end a longer one the user chose.
            _snoozedApps.AddOrUpdate(appPath, until, (_, current) => current > until ? current : until);
        }

        internal DateTime SnoozedUntil(string appPath) =>
            _snoozedApps.TryGetValue(appPath, out DateTime until) ? until : DateTime.MinValue;

        internal bool IsSnoozed(string appPath)
        {
            if (!_snoozedApps.TryGetValue(appPath, out DateTime snoozeUntil))
            {
                return false;
            }

            if (DateTime.UtcNow < snoozeUntil)
            {
                return true;
            }

            // Remove only the expired value, not a snooze set in the meantime.
            _snoozedApps.TryRemove(new KeyValuePair<string, DateTime>(appPath, snoozeUntil));
            return false;
        }

        public void ClearAllSnoozes()
        {
            _snoozedApps.Clear();
            _logAction("[EventListener] Cleared all snoozes.");
        }

        private bool ShouldProcessEvent(string appPath)
        {
            if (string.IsNullOrEmpty(appPath))
            {
                return false;
            }

            return !IsSnoozed(appPath) && _isLockdownEnabled();
        }

        private static string ParseDirectionFromCode(int directionCode)
        {
            return directionCode switch
            {
                FwpDirectionInbound => DirectionInbound,
                FwpDirectionOutbound => DirectionOutbound,
                _ => "Unknown" // Fallback, from 0/1
            };
        }

        private static string ParseDirection(string rawDirection)
        {
            if (string.IsNullOrEmpty(rawDirection))
            {
                return "Unknown";
            }

            if (rawDirection.Contains("14592") || rawDirection.Equals("Incoming", StringComparison.OrdinalIgnoreCase) || rawDirection.Equals("Inbound", StringComparison.OrdinalIgnoreCase))
            {
                return DirectionInbound;
            }

            if (rawDirection.Contains("14593") || rawDirection.Equals("Outgoing", StringComparison.OrdinalIgnoreCase) || rawDirection.Equals("Outbound", StringComparison.OrdinalIgnoreCase))
            {
                return DirectionOutbound;
            }

            return rawDirection; 
        }

        private static string GetValueFromXml(string xml, string elementName)
        {
            try
            {
                using var stringReader = new StringReader(xml);
                using var xmlReader = XmlReader.Create(stringReader, new XmlReaderSettings { ConformanceLevel = ConformanceLevel.Fragment });
                while (xmlReader.Read())
                {
                    if (xmlReader.NodeType == XmlNodeType.Element && xmlReader.Name == "Data")
                    {
                        if (xmlReader.GetAttribute("Name") == elementName)
                        {
                            if (xmlReader.IsEmptyElement)
                            {
                                return string.Empty;
                            }
                            xmlReader.Read();
                            if (xmlReader.NodeType == XmlNodeType.Text)
                            {
                                return xmlReader.Value;
                            }
                            return string.Empty;
                        }
                    }
                }
            }
            catch (XmlException ex)
            {
                AppLog.Report($"[XML PARSE ERROR] {ex.Message}");
            }
            catch (Exception ex)
            {
                AppLog.Report($"[UNEXPECTED XML ERROR] {ex.Message}");
            }
            return string.Empty;
        }

        public void Dispose()
        {
            Stop();
            GC.SuppressFinalize(this);
        }
    }
}
