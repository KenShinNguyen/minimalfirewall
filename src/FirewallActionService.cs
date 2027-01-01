using System.Data;
using System.IO;
using MinimalFirewall.TypedObjects;
using System.Collections.Generic;
using System.Linq;
using System.Windows.Forms;
using System.Threading.Tasks;
using System.Collections.Concurrent;
using System.Diagnostics;
using System;
using System.Threading;
using System.Text.Json;
using System.Security.Cryptography;
using System.Text;

namespace MinimalFirewall
{
    /// <summary>Live state of the two Block All Traffic rules.</summary>
    public enum BlockAllTrafficState
    {
        /// <summary>Neither Block All rule exists.</summary>
        Off,

        /// <summary>Both Block All rules exist and are active.</summary>
        On,

        /// <summary>Only one rule is left, or a rule was changed or cannot be read.</summary>
        Partial
    }

    public partial class FirewallActionsService(
        UserActivityLogger activityLogger,
        FirewallEventListenerService eventListenerService,
        FirewallSentryService sentryService,
        PublisherWhitelistService whitelistService,
        WildcardRuleService wildcardRuleService,
        FirewallDataService dataService,
        IFirewallBackend? policyBackend = null,
        ISystemFirewallRuleBackend? systemRuleBackend = null,
        IFirewallRuleLifecycleBackend? ruleLifecycleBackend = null,
        IFirewallRuleQueryBackend? ruleQueryBackend = null,
        IFirewallRuleCreationBackend? ruleCreationBackend = null,
        IFirewallProfileGuardBackend? profileGuardBackend = null) : IDisposable
    {
        public FirewallSentryService SentryService => sentryService;

        private readonly PublisherWhitelistService _whitelistService = whitelistService;
        // Test seam: unit tests never register an operating-system task.
        internal Func<string> GetAccountCondition { get; set; } = SignedInUser.GetFirewallCondition;

        internal Action<Guid, DateTime, Action> ArmTemporaryExpiry { get; set; } =
            WindowsTemporaryRuleExpiryBackend.ArmAndWrite;

        private TemporaryRuleManager _temporaryRuleManager = new();

        /// <summary>Where temporary rule expiries are kept; replaceable for tests.</summary>
        internal TemporaryRuleManager TemporaryRuleStore
        {
            get => _temporaryRuleManager;
            set => _temporaryRuleManager = value ?? throw new ArgumentNullException(nameof(value));
        }
        private readonly WildcardRuleService _wildcardRuleService = wildcardRuleService;
        private readonly FirewallDataService _dataService = dataService;
        private readonly IFirewallBackend _policyBackend = policyBackend ?? new WindowsFirewallBackend();
        private readonly ISystemFirewallRuleBackend _systemRuleBackend = systemRuleBackend ?? new WindowsSystemFirewallRuleBackend();
        private readonly IFirewallRuleLifecycleBackend _ruleLifecycleBackend = ruleLifecycleBackend ?? new WindowsFirewallRuleLifecycleBackend();
        private readonly IFirewallRuleQueryBackend _ruleQueryBackend = ruleQueryBackend ?? new WindowsFirewallRuleQueryBackend();
        private readonly IFirewallRuleCreationBackend _ruleCreationBackend = ruleCreationBackend ?? new WindowsFirewallRuleCreationBackend();
        private ApplicationRuleReplacementService? _applicationRuleReplacementService;
        private readonly IFirewallProfileGuardBackend _profileGuardBackend = profileGuardBackend ?? new WindowsFirewallProfileGuardBackend();
        private SecureProfileGuard? _lockdownGuard;

        /// <summary>Secure Profile: restores Lockdown Mode when another program changes a profile.</summary>
        public SecureProfileGuard LockdownGuard => _lockdownGuard ??= new SecureProfileGuard(_profileGuardBackend, activityLogger);

        private readonly RuleMutationCoordinator _ruleMutationCoordinator = new(ruleCreationBackend ?? new WindowsFirewallRuleCreationBackend(), activityLogger);

        // Timer cleanup management
        private readonly ConcurrentDictionary<string, System.Threading.Timer> _temporaryRuleTimers = new();
        private volatile bool _disposed;

        private const string CryptoRuleName = "Minimal Firewall System - Certificate Checks";
        private const string DhcpRuleName = "Minimal Firewall System - DHCP Client";
        private const string NcsiRuleName = "Minimal Firewall System - Network Status (NCSI)";
        internal const string SystemRulePrefix = "Minimal Firewall System - ";
        internal const string KernelRuleName = "Minimal Firewall System - Kernel/Hyper-V";
        internal const string WslRelayRuleName = "Minimal Firewall System - WSL Relay (ICS)";
        internal const string NtpRuleName = "Minimal Firewall System - Time Sync (W32Time)";
        internal const string DnsClientRuleName = "Minimal Firewall System - DNS Client";
        internal const string DnsClientTcpRuleName = "Minimal Firewall System - DNS Client (TCP)";
        internal const string Dhcpv6RuleName = "Minimal Firewall System - DHCPv6 Client";

        /// <summary>
        /// Full path of the service host. Windows Firewall matches a rule's program by its full
        /// path, as Windows' own rules spell it; a bare "svchost.exe" may match nothing and leave
        /// DHCP, DNS and the network status probe blocked in Lockdown.
        /// </summary>
        internal const string SvchostPath = @"%SystemRoot%\System32\svchost.exe";

        internal const string SmbInternetBlockRuleName = "Minimal Firewall System - Block SMB to Internet";

        // Every public IPv4 range plus IPv6 global unicast (2000::/3). Private, CGNAT (100.64/10,
        // used by Tailscale and similar), loopback, link-local and multicast ranges are left out,
        // so file shares on the local network and over private VPNs keep working.
        internal const string InternetRemoteAddresses =
            "1.0.0.0-9.255.255.255," +
            "11.0.0.0-100.63.255.255," +
            "100.128.0.0-126.255.255.255," +
            "128.0.0.0-169.253.255.255," +
            "169.255.0.0-172.15.255.255," +
            "172.32.0.0-192.167.255.255," +
            "192.169.0.0-223.255.255.255," +
            "2000::-3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";

        private volatile bool _wslSupportEnabled;

        /// <summary>
        /// When on, Lockdown also lets the kernel (System) and Internet Connection Sharing reach any
        /// address, which WSL2 and Hyper-V NAT need. When off, the kernel only reaches the local
        /// subnet. Changing it while Lockdown is on takes effect after
        /// <see cref="EnsureLockdownPrerequisitesOnStartup"/> (or the next Lockdown toggle).
        /// </summary>
        public bool WslSupportEnabled
        {
            get => _wslSupportEnabled;
            set => _wslSupportEnabled = value;
        }
        internal const string BlockAllOutboundRuleName = "Minimal Firewall System - Block All Outbound";
        internal const string BlockAllInboundRuleName = "Minimal Firewall System - Block All Inbound";
        private const string BlockAllDescription =
            "Blocks all network traffic, including allowed programs, until turned off from the Minimal Firewall tray menu.";

        private volatile bool _isBlockAllTrafficActive;

        public BackgroundFirewallTaskService? BackgroundTaskService { get; set; }

        public void Dispose()
        {
            Dispose(true);
            GC.SuppressFinalize(this);
        }

        protected virtual void Dispose(bool disposing)
        {
            if (!_disposed)
            {
                // First, so an expiry that is running now cannot arm a new timer.
                _disposed = true;
                if (disposing)
                {
                    foreach (var timer in _temporaryRuleTimers.Values)
                    {
                        timer.Dispose();
                    }
                    _temporaryRuleTimers.Clear();
                    _lockdownGuard?.Dispose();
                }
            }
        }

        private void LogLifecycleFailure(FirewallRuleLifecycleOperationResult result, string message)
        {
            if (result.Exception is not null)
            {
                // Preserve exception type and HRESULT in the error log instead of downgrading to debug output.
                activityLogger.LogException(message.TrimEnd('.'), result.Exception);
                return;
            }

            activityLogger.LogDebug(
                string.IsNullOrWhiteSpace(result.Error) ? message : $"{message} {result.Error}");
        }

        internal const string TemporaryRulePrefix = TemporaryGrantExpiryDefinition.RulePrefix;
        internal const string TemporaryAllowAllRulePrefix = TemporaryGrantExpiryDefinition.AllowAllRulePrefix;

        private static bool IsOwnedTemporaryRule(FirewallRuleSnapshot rule, string? marker = null)
            => (marker == null || rule.Description == marker) && TemporaryGrantExpiryDefinition.IsOwnedRule(rule);

        // The tracking file and display names are not authority to delete an unrelated Windows rule.
        private FirewallRuleLifecycleOperationResult DeleteOwnedTemporaryRules(IReadOnlyCollection<string> names, string? marker = null)
        {
            var query = _ruleQueryBackend.GetAllRuleSnapshots();
            if (!query.Succeeded || query.Value == null || query.RuleFailures.Count > 0)
                return FirewallRuleLifecycleOperationResult.Failure(query.Error ?? "Incomplete firewall rule inventory.", query.Exception);

            var targets = names.ToHashSet(StringComparer.OrdinalIgnoreCase);
            var owned = query.Value.Where(r => targets.Contains(r.Name) && IsOwnedTemporaryRule(r, marker)).ToList();
            return owned.Count == 0 ? FirewallRuleLifecycleOperationResult.Success() : _ruleLifecycleBackend.DeleteExactRules(owned);
        }

        public void CleanupTemporaryRulesOnStartup()
        {
            // An allow-all rule left by a crash belongs to the previous session; never carry it over.
            RemoveTemporaryAllowAllRules();

            // A temporary rule without a record (lost or unreadable tracking file, or a crash
            // between creating the rule and saving its expiry) would never expire: remove it.
            RemoveOrphanedTemporaryRules();

            var expiredRules = _temporaryRuleManager.GetExpiredRules();
            if (expiredRules.Count != 0)
            {
                var ruleNamesToRemove = expiredRules.Keys.ToList();
                var result = DeleteOwnedTemporaryRules(ruleNamesToRemove);
                if (!result.Succeeded)
                {
                    LogLifecycleFailure(result, "CleanupTemporaryRulesOnStartup failed.");
                    foreach (var ruleName in ruleNamesToRemove)
                    {
                        SetupRuleTimer(ruleName, TemporaryRuleRetryDelay);
                    }
                }
                else
                {
                    foreach (var ruleName in ruleNamesToRemove)
                    {
                        _temporaryRuleManager.Remove(ruleName);
                    }

                    activityLogger.LogDebug($"Cleaned up {ruleNamesToRemove.Count} expired temporary rules on startup.");
                }
            }

            // Re-arm rules that outlived a restart; otherwise they stay until the next startup after expiry.
            foreach (var (ruleName, expiryUtc) in _temporaryRuleManager.GetActiveRules())
            {
                if (!_temporaryRuleTimers.ContainsKey(ruleName))
                {
                    SetupRuleTimer(ruleName, TimeSpan.FromTicks(Math.Max(0, (expiryUtc - DateTime.UtcNow).Ticks)));
                }
            }
        }

        internal void RemoveOrphanedTemporaryRules()
        {
            var query = _ruleQueryBackend.GetAllRuleSnapshots();
            if (!query.Succeeded || query.Value == null)
            {
                LogQueryFailure(query, "RemoveOrphanedTemporaryRules could not read the firewall rules.");
                return;
            }

            var orphans = query.Value
                .Where(rule => IsOwnedTemporaryRule(rule) && !_temporaryRuleManager.IsTracked(rule.Name))
                .Select(rule => rule.Name)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            if (orphans.Count == 0)
            {
                return;
            }

            var result = DeleteOwnedTemporaryRules(orphans);
            if (!result.Succeeded)
            {
                LogLifecycleFailure(result, "RemoveOrphanedTemporaryRules failed.");
                foreach (var name in orphans)
                {
                    SetupRuleTimer(name, TemporaryRuleRetryDelay);
                }

                return;
            }

            activityLogger.LogChange("Temporary Rule Removed", $"Removed {orphans.Count} temporary rule(s) whose expiry was no longer known.");
        }

        /// <summary>
        /// Removes any active "allow all outbound" rule. It disables Lockdown for every program, so it
        /// must not outlive the app: call on exit; startup also removes one left by a crash.
        /// Upstream hardening: the live firewall is read too, because the tracking file can be missing,
        /// stale or unwritten after a crash.
        /// </summary>
        public bool RemoveTemporaryAllowAllRules()
        {
            var query = _ruleQueryBackend.GetAllRuleSnapshots();
            if (!query.Succeeded || query.Value == null || query.RuleFailures.Count > 0)
            {
                LogQueryFailure(query, "RemoveTemporaryAllowAllRules could not read the complete firewall inventory.");
                return false;
            }

            static bool IsOwnedAllowAll(FirewallRuleSnapshot rule) =>
                rule.Name.StartsWith(TemporaryAllowAllRulePrefix, StringComparison.OrdinalIgnoreCase) &&
                IsOwnedTemporaryRule(rule);

            var liveNames = query.Value.Where(IsOwnedAllowAll).Select(rule => rule.Name);
            var trackedNames = _temporaryRuleManager.GetActiveRules().Keys
                .Concat(_temporaryRuleManager.GetExpiredRules().Keys)
                .Where(name => name.StartsWith(TemporaryAllowAllRulePrefix, StringComparison.OrdinalIgnoreCase));

            var names = liveNames.Concat(trackedNames)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            if (names.Count == 0)
            {
                return true;
            }

            // Keep the tracking records when deletion fails, so a later startup can retry.
            var result = DeleteOwnedTemporaryRules(names);
            if (!result.Succeeded)
            {
                LogLifecycleFailure(result, "RemoveTemporaryAllowAllRules failed.");
                return false;
            }

            // A success response is not proof the previous grant is gone.
            var verify = _ruleQueryBackend.GetAllRuleSnapshots();
            if (!verify.Succeeded || verify.Value == null || verify.RuleFailures.Count > 0 ||
                verify.Value.Any(IsOwnedAllowAll))
            {
                LogQueryFailure(verify, "RemoveTemporaryAllowAllRules could not verify that the previous grant is gone.");
                return false;
            }

            foreach (var name in names)
            {
                _temporaryRuleManager.Remove(name);
                if (_temporaryRuleTimers.TryRemove(name, out var timer))
                {
                    timer.Dispose();
                }
            }

            activityLogger.LogChange("Temporary Rule Removed", "Allow all outbound traffic ended.");
            return true;
        }

        private int _allowAllOperationInProgress;

        /// <summary>
        /// Upstream PR #189, for installers and updaters: a program-less allow rule lets everything
        /// through the Lockdown default block for <paramref name="duration"/>, then removes itself.
        /// Explicit block rules (including Block All Traffic) still take precedence.
        /// A new allowance replaces an existing one, and a partial creation is rolled back.
        /// </summary>
        public bool CreateTemporaryAllowAllOutbound(TimeSpan duration)
        {
            if (duration <= TimeSpan.Zero)
            {
                return false;
            }

            // Repeated tray clicks must not leave overlapping allow-all rules.
            if (Interlocked.Exchange(ref _allowAllOperationInProgress, 1) != 0)
            {
                return false;
            }

            const string ruleName = TemporaryAllowAllRulePrefix + "Outbound";
            try
            {
                if (!RemoveTemporaryAllowAllRules())
                    throw new InvalidOperationException("A previous allow-all grant could not be removed. Refusing to create an overlapping grant.");

                GrantTemporaryRules(duration, [(ruleName, (actualName, marker) =>
                {
                    BuildAndCreateRule(actualName, marker, MFWConstants.MainRuleGroup,
                        Directions.Outgoing, Actions.Allow, ProtocolTypes.Any.Value, "", "", RuleType.Program);
                })]);
                activityLogger.LogChange("Temporary Rule Created", $"Allowed all outbound traffic for {duration.TotalMinutes:0.##} minutes.");
                return true;
            }
            catch (Exception ex)
            {
                activityLogger.LogException("CreateTemporaryAllowAllOutbound", ex);
                ShowAllowAllMessage("Failed to allow all outbound traffic.\nCheck debug_log.txt for details.");
                return false;
            }
            finally
            {
                Volatile.Write(ref _allowAllOperationInProgress, 0);
            }
        }

        protected virtual void ShowAllowAllMessage(string text)
            => SafeShowMessageBox(text, "Allow All Outbound", MessageBoxButtons.OK, MessageBoxIcon.Error);

        private void LogQueryFailure<T>(FirewallRuleQueryResult<T> result, string message)
        {
            if (result.Exception is not null)
            {
                activityLogger.LogException(message.TrimEnd('.'), result.Exception);
                return;
            }

            activityLogger.LogDebug(
                string.IsNullOrWhiteSpace(result.Error) ? message : $"{message} {result.Error}");
        }

        private void LogRuleFailures<T>(FirewallRuleQueryResult<T> result, string context)
        {
            foreach (var failure in result.RuleFailures)
            {
                activityLogger.LogException($"{context} '{failure.RuleName}'", failure.Exception);
            }
        }

        /// <summary>
        /// Throws before anything is changed when the targets cannot be verified. Returning quietly
        /// would make the caller's task count as successful and show a rule that does not exist.
        /// Returns the rules that were read.
        /// </summary>
        private IReadOnlyList<FirewallRuleSnapshot> VerifyUnscopedMutationTargets(Func<FirewallRuleSnapshot, bool> matches)
        {
            var snapshot = _ruleQueryBackend.GetAllRuleSnapshots();
            if (!snapshot.Succeeded || snapshot.Value == null || snapshot.RuleFailures.Count != 0)
            {
                LogQueryFailure(snapshot, "Cannot verify complete firewall rule targets. No rules changed.");
                LogRuleFailures(snapshot, "Cannot verify firewall rule target");
                throw new InvalidOperationException(DescribeIncompleteInventory(snapshot), snapshot.Exception);
            }

            FirewallPackageScope.RefuseConflictingTargets(snapshot.Value, matches);
            return snapshot.Value;
        }

        private static string DescribeIncompleteInventory<T>(FirewallRuleQueryResult<T> snapshot)
        {
            string unreadable = string.Join(", ", snapshot.RuleFailures.Take(3).Select(failure => $"'{failure.RuleName}'"));
            return "Windows Firewall rules could not be read completely, so no rules were changed." +
                (unreadable.Length > 0 ? $" Unreadable: {unreadable}." : string.Empty) +
                (string.IsNullOrWhiteSpace(snapshot.Error) ? string.Empty : $" {snapshot.Error}");
        }

        /// <summary>
        /// Removes the general block rules of a program that is about to be allowed: Block wins over
        /// Allow. Returns the inventory without them.
        /// </summary>
        private IReadOnlyList<FirewallRuleSnapshot> DeleteGeneralBlockRules(string appPath, IReadOnlyList<FirewallRuleSnapshot> inventory)
        {
            string normalizedAppPath = PathResolver.NormalizePath(appPath);
            var rulesToDelete = inventory.Where(rule =>
                MfwRuleGroups.IsMfwGroup(rule.Grouping) &&
                rule.Protocol == ProtocolTypes.Any.Value &&
                !rule.IsAllow &&
                rule.LocalPorts == "*" &&
                rule.RemotePorts == "*" &&
                string.Equals(PathResolver.NormalizePath(rule.ApplicationName), normalizedAppPath, StringComparison.OrdinalIgnoreCase))
                .ToList();
            if (rulesToDelete.Count == 0)
            {
                return inventory;
            }

            activityLogger.LogDebug($"Auto-deleting general block rule(s) for {appPath} to apply new Allow rule: {string.Join(", ", rulesToDelete.Select(rule => rule.Name))}");
            var result = _ruleLifecycleBackend.DeleteExactRules(rulesToDelete);
            if (!result.Succeeded)
            {
                LogLifecycleFailure(result, $"Auto-deleting rules for {appPath} failed.");
                // The new rule would have no effect.
                throw new InvalidOperationException($"The existing block rule for {appPath} could not be removed. {result.Error}", result.Exception);
            }

            foreach (var rule in rulesToDelete)
            {
                activityLogger.LogChange("Rule Auto-Deleted", rule.Name);
            }

            return VerifiedRuleImport.ExceptCopies(inventory, rulesToDelete);
        }

        public void ApplyApplicationRuleChange(List<string> appPaths, string action, string? wildcardSourcePath = null, string? autoAllowedPublisher = null, string remoteAddresses = AnyRemoteAddress)
        {
            if (appPaths == null) return;

            var normalizedAppPaths = appPaths.Where(p => !string.IsNullOrWhiteSpace(p)).Select(PathResolver.NormalizePath).Where(p => !string.IsNullOrEmpty(p)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (normalizedAppPaths.Count == 0) return;
            var inventory = VerifyUnscopedMutationTargets(r => normalizedAppPaths.Contains(
                PathResolver.NormalizePath(r.ApplicationName), StringComparer.OrdinalIgnoreCase));
            if (action.StartsWith("Allow", StringComparison.OrdinalIgnoreCase))
            {
                foreach (var appPath in normalizedAppPaths)
                {
                    inventory = DeleteGeneralBlockRules(appPath, inventory);
                }
            }

            // One program that cannot be handled must not stop the others, but it must be reported.
            var failures = new List<string>();
            foreach (var appPath in normalizedAppPaths)
            {
                if (!File.Exists(appPath) && !appPath.Contains("WindowsApps", StringComparison.OrdinalIgnoreCase) && !appPath.Contains("SystemApps", StringComparison.OrdinalIgnoreCase))
                {
                    activityLogger.LogDebug($"[Validation] Skipped creating rule for non-existent path: {appPath}");
                    failures.Add($"The program no longer exists: {appPath}");
                    continue;
                }

                if (string.IsNullOrEmpty(wildcardSourcePath))
                {
                    bool inbound = action.Contains("Inbound") || action.Contains("(All)");
                    bool outbound = action.Contains("Outbound") || action.Contains("(All)");
                    var rulesToRemove = inventory.Where(rule =>
                        ((inbound && rule.Direction == (int)Directions.Incoming) ||
                         (outbound && rule.Direction == (int)Directions.Outgoing)) &&
                        string.Equals(PathResolver.NormalizePath(rule.ApplicationName), appPath, StringComparison.OrdinalIgnoreCase))
                        .ToList();
                    if (rulesToRemove.Count != 0)
                    {
                        var deleteResult = _ruleLifecycleBackend.DeleteExactRules(rulesToRemove);
                        if (!deleteResult.Succeeded)
                        {
                            LogLifecycleFailure(deleteResult, $"Delete conflicting application rules for {appPath} failed.");
                            failures.Add($"The existing rules for {appPath} could not be removed. {deleteResult.Error}");
                            continue;
                        }

                        inventory = VerifiedRuleImport.ExceptCopies(inventory, rulesToRemove);
                    }
                }

                string appName = Path.GetFileNameWithoutExtension(appPath);
                void createRule(string baseName, Directions dir, Actions act)
                {
                    string description;
                    if (!string.IsNullOrEmpty(wildcardSourcePath))
                    {
                        description = $"{MFWConstants.WildcardDescriptionPrefix}{wildcardSourcePath}]";
                    }
                    else if (!string.IsNullOrEmpty(autoAllowedPublisher))
                    {
                        description = $"{MFWConstants.AutoAllowPublisherPrefix}{autoAllowedPublisher}]";
                    }
                    else
                    {
                        description = "";
                    }
                    CreateApplicationRule(baseName, appPath, dir, act, ProtocolTypes.Any.Value, description, remoteAddresses);
                }

                ApplyRuleAction(appName, action, createRule);

                activityLogger.LogChange("Rule Changed", action + " for " + appPath);
            }

            if (failures.Count > 0)
            {
                throw new InvalidOperationException(
                    $"{failures.Count} of {normalizedAppPaths.Count} program(s) could not be changed:\n" +
                    string.Join("\n", failures.Take(5)) +
                    (failures.Count > 5 ? $"\n...and {failures.Count - 5} more." : string.Empty));
            }
        }

        private static void ProcessTcpAndUdpRules(Directions parsedDirection, Action<Directions, int, string> ruleCreationAction)
        {
            (int Code, string Suffix)[] protocols = [(6, " - TCP"), (17, " - UDP")];
            foreach (var (Code, Suffix) in protocols)
            {
                if (parsedDirection.HasFlag(Directions.Incoming))
                {
                    ruleCreationAction(Directions.Incoming, Code, Suffix);
                }
                if (parsedDirection.HasFlag(Directions.Outgoing))
                {
                    ruleCreationAction(Directions.Outgoing, Code, Suffix);
                }
            }
        }

        public void ApplyServiceRuleChange(string serviceName, string action, string? appPath = null, string remoteAddresses = AnyRemoteAddress)
        {
            if (string.IsNullOrEmpty(serviceName))
            {
                return;
            }

            if (!ParseActionString(action, out Actions parsedAction, out Directions parsedDirection))
            {
                return;
            }

            VerifyUnscopedMutationTargets(r => string.Equals(r.ServiceName, serviceName, StringComparison.OrdinalIgnoreCase));

            // DeleteConflictingServiceRules deletes the matched rules itself.
            foreach (var conflictDirection in new[] { Directions.Incoming, Directions.Outgoing })
            {
                if (!parsedDirection.HasFlag(conflictDirection)) continue;

                var deletion = _ruleLifecycleBackend.DeleteConflictingServiceRules(serviceName, parsedAction, conflictDirection);
                if (!deletion.Succeeded)
                {
                    LogLifecycleFailure(deletion, $"Delete conflicting service rules for {serviceName} failed.");
                    throw new InvalidOperationException($"The existing rules for service {serviceName} could not be removed. {deletion.Error}", deletion.Exception);
                }
            }

            ProcessTcpAndUdpRules(parsedDirection, (dir, proto, suffix) =>
            {
                string dirStr = dir == Directions.Incoming ? "In" : "Out";
                CreateServiceRule($"{serviceName} - {dirStr}{suffix}", serviceName, dir, parsedAction, proto, appPath, remoteAddresses);
            });

            activityLogger.LogChange("Service Rule Changed", action + " for " + serviceName);
        }

        public void ApplyUwpRuleChange(List<UwpApp> uwpApps, string action)
        {
            // INetFwRules.Add does not support rules with LocalAppPackageId.
            // A PFN in Description is NOT an application filter. Fail before DeleteUwp.
            throw new NotSupportedException(FirewallRuleCreationMapper.PackageScopeUnavailable);
        }

        private void ExecuteRuleDeletion(
            IReadOnlyList<string> items,
            Func<IReadOnlyList<string>, FirewallRuleLifecycleOperationResult> deleteAction,
            string logPrefix)
            => _ruleMutationCoordinator.ExecuteRuleDeletion(items, deleteAction, logPrefix);

        public void DeleteApplicationRules(List<string> appPaths) =>
            ExecuteRuleDeletion(appPaths, _ruleLifecycleBackend.DeleteByPath, "Rule");

        private ApplicationRuleReplacementService ApplicationRules =>
            _applicationRuleReplacementService ??= new ApplicationRuleReplacementService(
                _ruleQueryBackend,
                _ruleLifecycleBackend,
                _ruleCreationBackend);

        public ApplicationRuleReplacementPreview PreviewApplicationRuleReplacement(
            string appPath,
            Directions directions,
            string action) =>
            ApplicationRules.PreviewReplacement(appPath, directions, action);

        /// <summary>
        /// A fresh read of every rule. Throws when the firewall cannot be read; rules that could not
        /// be read individually are skipped (mutations re-read and refuse a partial view).
        /// </summary>
        public IReadOnlyList<FirewallRuleSnapshot> GetAllRuleSnapshots()
        {
            var result = _ruleQueryBackend.GetAllRuleSnapshots();
            if (!result.Succeeded || result.Value == null)
            {
                throw new InvalidOperationException(result.Error ?? "The firewall rules could not be read.");
            }

            return result.Value;
        }

        public ApplicationRuleDeletionPreview PreviewApplicationRuleDeletion(string appPath) =>
            ApplicationRules.PreviewDeletion(appPath);

        /// <summary>
        /// Replaces every rule of the executable in the chosen directions. Throws when the
        /// replacement fails, after restoring the original rules, so the task queue reports it.
        /// </summary>
        public void ReplaceApplicationRules(string appPath, Directions directions, string action)
        {
            try
            {
                ApplicationRules.ReplaceApplicationRules(appPath, directions, action);
                activityLogger.LogChange("Application Rules Replaced", $"{action} {directions} for {appPath}");
            }
            catch (Exception ex) when (ex is InvalidOperationException or FileNotFoundException)
            {
                activityLogger.LogException("ReplaceApplicationRules", ex);
                throw;
            }
        }

        /// <summary>Deletes every rule of the executable, exactly as read, then checks none remain.</summary>
        public void DeleteAllRulesForApplication(string appPath)
        {
            try
            {
                ApplicationRules.DeleteAllRulesForApplication(appPath);
                activityLogger.LogChange("Application Rules Deleted", appPath);
            }
            catch (InvalidOperationException ex)
            {
                activityLogger.LogException("DeleteAllRulesForApplication", ex);
                throw;
            }
        }

        /// <summary>
        /// Deletes the single live rule the row was read from. Rules sharing its name are left alone.
        /// </summary>
        public void DeleteSelectedRule(FirewallRuleSnapshot rule)
        {
            if (!ApplicationRules.TryDeleteExactRule(rule, out string error))
            {
                var failure = new InvalidOperationException(error);
                activityLogger.LogException("DeleteSelectedRule", failure);
                throw failure;
            }

            activityLogger.LogChange("Rule Deleted", rule.Name);
        }

        public void DeleteUwpRules(List<string> packageFamilyNames) =>
            ExecuteRuleDeletion(packageFamilyNames, _ruleLifecycleBackend.DeleteUwp, "UWP Rule");

        /// <summary>
        /// Deletes the rules the user selected. Throws, deleting nothing, when they cannot be deleted
        /// or told apart from others with the same name. A rule that is already gone is not an error.
        /// </summary>
        public void DeleteAdvancedRules(IReadOnlyList<AdvancedRuleViewModel> selected)
        {
            if (selected.Count == 0) return;

            var targets = FindSelectedRules(selected, [.. GetAllRuleSnapshots()]);
            if (targets.Count == 0) return;

            var result = _ruleLifecycleBackend.DeleteExactRules(targets);
            if (!result.Succeeded)
            {
                LogLifecycleFailure(result, $"DeleteAdvancedRules failed for {string.Join(", ", targets.Select(rule => rule.Name))}.");
                throw new InvalidOperationException(result.Error ?? "The selected rules could not be deleted.", result.Exception);
            }

            foreach (var rule in targets)
            {
                activityLogger.LogChange("Advanced Rule Deleted", rule.Name);
            }
        }

        private static List<FirewallRuleSnapshot> FindSelectedRules(
            IReadOnlyList<AdvancedRuleViewModel> selected, List<FirewallRuleSnapshot> live)
        {
            var targets = new List<FirewallRuleSnapshot>();
            var changed = new List<AdvancedRuleViewModel>();

            void Take(FirewallRuleSnapshot rule)
            {
                targets.Add(rule);
                live.Remove(rule);
            }

            foreach (var rule in selected)
            {
                var match = live.Find(candidate => rule.HasSameSettings(FirewallDataService.CreateAdvancedRuleViewModel(candidate)));
                if (match is null) changed.Add(rule);
                else Take(match);
            }

            // Changed since it was listed (for example disabled): the name still identifies it while
            // only one rule is left with that name.
            foreach (var rule in changed)
            {
                var sameName = live.FindAll(candidate => string.Equals(candidate.Name, rule.Name, StringComparison.OrdinalIgnoreCase));
                if (sameName.Count > 1)
                    throw new InvalidOperationException($"Several rules are named '{rule.Name}' and the selected one has changed. Nothing was deleted. Refresh the rule list and try again.");
                if (sameName.Count == 1) Take(sameName[0]);
            }

            return targets;
        }

        public void DeleteRulesForWildcard(WildcardRule wildcard)
        {
            if (wildcard == null)
            {
                return;
            }

            // Rules carry a tag for their own wildcard, so removing one wildcard leaves the
            // rules of another wildcard on the same folder alone (upstream).
            var result = _ruleLifecycleBackend.DeleteByDescription(GetWildcardDescription(wildcard));
            if (!result.Succeeded)
            {
                LogLifecycleFailure(result, $"DeleteRulesForWildcard failed for {wildcard.FolderPath}.");
                return;
            }

            // Older versions tagged rules with the folder only. Those cannot be told apart, so remove
            // them only when no other wildcard still uses the folder.
            string folder = PathResolver.NormalizePath(wildcard.FolderPath).TrimEnd('\\', '/');
            bool folderStillUsed = (_wildcardRuleService?.GetRules() ?? []).Any(other =>
                !WildcardRuleService.RulesEqual(other, wildcard) &&
                string.Equals(PathResolver.NormalizePath(other.FolderPath).TrimEnd('\\', '/'), folder, StringComparison.OrdinalIgnoreCase));

            if (!folderStillUsed)
            {
                var legacy = _ruleLifecycleBackend.DeleteByDescription($"{MFWConstants.WildcardDescriptionPrefix}{wildcard.FolderPath}]");
                if (!legacy.Succeeded)
                {
                    LogLifecycleFailure(legacy, $"DeleteRulesForWildcard (legacy tag) failed for {wildcard.FolderPath}.");
                }
            }

            activityLogger.LogChange("Wildcard Rules Deleted", $"Deleted rules for folder {wildcard.FolderPath}");
        }

        private static bool IsAnyValue(string? value) =>
            string.IsNullOrWhiteSpace(value) || value.Trim() == "*";

        private static string NormalizeAnyValue(string? value) =>
            IsAnyValue(value) ? "*" : value!.Trim();

        // One tag per wildcard definition. It still starts with the folder tag prefix, so
        // grouping and the "is a wildcard rule" checks keep working.
        // Windows Firewall rejects a description that contains '|', and a folder, port or address
        // list can be long, so the definition is stored as a hash (same format as upstream).
        internal static string GetWildcardDescription(WildcardRule rule)
        {
            string key = string.Join(
                "|",
                PathResolver.NormalizePath(rule.FolderPath),
                string.IsNullOrWhiteSpace(rule.ExeName) ? "*" : rule.ExeName.Trim(),
                rule.Action.Trim(),
                rule.Protocol,
                NormalizeAnyValue(rule.LocalPorts),
                NormalizeAnyValue(rule.RemotePorts),
                NormalizeAnyValue(rule.RemoteAddresses)).ToUpperInvariant();
            string hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(key)));
            return $"{MFWConstants.WildcardDescriptionPrefix}v2:{hash}]";
        }



        // Lockdown rules whose last create/update failed in this session. A rule that could not
        // be put in place is reported even when its live state cannot be read.
        private readonly ConcurrentDictionary<string, byte> _failedSystemRules = new(StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// The allow rules Windows needs to stay online in Lockdown, for the current WSL setting:
        /// certificate checks, DHCP, DHCPv6, network status, time, DNS (UDP and TCP), the kernel
        /// rule and, with WSL support on, the ICS relay. Block rules are left out: their absence
        /// cannot take Windows offline.
        /// </summary>
        internal static IReadOnlyList<SystemFirewallRuleDefinition> RequiredLockdownAllowRules(bool wslSupport)
        {
            var rules = new List<SystemFirewallRuleDefinition>
            {
                CryptoRuleDefinition(),
                DhcpRuleDefinition(),
                Dhcpv6RuleDefinition(),
                NetworkStatusRuleDefinition(),
                TimeSyncRuleDefinition(),
                DnsClientUdpRuleDefinition(),
                DnsClientTcpRuleDefinition(),
                KernelRuleDefinition(wslSupport),
            };
            if (wslSupport)
            {
                rules.Add(WslRelayRuleDefinition());
            }

            return rules;
        }

        /// <summary>
        /// Names of the required Lockdown allow rules that are missing, disabled or changed in the
        /// live firewall, or that could not be created in this session. Every required rule is
        /// checked, not only the ones created successfully, so a DHCP or DNS rule that failed to
        /// be created is reported rather than silently skipped.
        /// </summary>
        public IReadOnlyList<string> FindInactiveLockdownRules()
        {
            var inactive = new List<string>();
            foreach (var definition in RequiredLockdownAllowRules(_wslSupportEnabled))
            {
                var state = _systemRuleBackend.GetRuleState(definition);
                bool failedToCreate = _failedSystemRules.ContainsKey(definition.Name);
                if (state is SystemFirewallRuleState.Missing or SystemFirewallRuleState.Mismatched ||
                    (failedToCreate && state != SystemFirewallRuleState.Active))
                {
                    inactive.Add(definition.Name);
                }
            }

            return inactive;
        }

        /// <summary>Required Lockdown allow rules whose live state could not be read (and that did not fail to be created).</summary>
        public int CountUnverifiableLockdownRules() =>
            RequiredLockdownAllowRules(_wslSupportEnabled).Count(definition =>
                !_failedSystemRules.ContainsKey(definition.Name) &&
                _systemRuleBackend.GetRuleState(definition) == SystemFirewallRuleState.Unknown);

        private bool ManageSystemRule(SystemFirewallRuleDefinition definition, bool enable)
            => ManageSystemRule(
                definition.Name,
                definition.Description,
                definition.ApplicationName,
                definition.ServiceName,
                definition.Protocol,
                definition.RemotePorts,
                definition.LocalPorts,
                enable,
                definition.Direction,
                definition.Action,
                definition.RemoteAddresses);

        private static SystemFirewallRuleDefinition ServiceAllowRule(
            string name,
            string description,
            string serviceName,
            SystemFirewallRuleProtocol protocol,
            string remotePorts,
            string localPorts)
            => new(
                name,
                description,
                SvchostPath,
                serviceName,
                SystemFirewallRuleDirection.Outbound,
                SystemFirewallRuleAction.Allow,
                protocol,
                remotePorts,
                localPorts,
                Enabled: true);

        // Consolidated helper for System Rules (Crypto/DHCP)
        protected bool ManageSystemRule(
            string ruleName,
            string description,
            string applicationName,
            string serviceName,
            SystemFirewallRuleProtocol protocol,
            string remotePorts,
            string localPorts,
            bool enable,
            SystemFirewallRuleDirection direction = SystemFirewallRuleDirection.Outbound,
            SystemFirewallRuleAction action = SystemFirewallRuleAction.Allow,
            string remoteAddresses = "*")
        {
            var definition = new SystemFirewallRuleDefinition(
                ruleName,
                description,
                applicationName,
                serviceName,
                direction,
                action,
                protocol,
                remotePorts,
                localPorts,
                Enabled: true,
                RemoteAddresses: remoteAddresses);

            var result = enable
                ? _systemRuleBackend.EnsureRule(definition)
                : _systemRuleBackend.RemoveRule(ruleName);

            if (result.Succeeded || !enable)
            {
                _failedSystemRules.TryRemove(ruleName, out _);
            }
            else
            {
                _failedSystemRules[ruleName] = 0;
            }

            if (!result.Succeeded)
            {
                activityLogger.LogException(
                    $"ManageSystemRule '{ruleName}' (enable: {enable})",
                    new InvalidOperationException(result.Error ?? "System firewall rule operation failed."));
                return false;
            }

            activityLogger.LogDebug(
                enable
                    ? $"Ensured system rule: {ruleName}"
                    : $"Disabled/Deleted system rule: {ruleName}");
            return true;
        }

        internal static SystemFirewallRuleDefinition CryptoRuleDefinition()
            => ServiceAllowRule(
                CryptoRuleName,
                "Allows Windows to check for certificate revocation online. Essential for the 'auto-allow trusted' feature in Lockdown Mode.",
                "CryptSvc",
                SystemFirewallRuleProtocol.Tcp,
                "80,443", // Remote
                "*");     // Local

        private bool ManageCryptoServiceRule(bool enable) => ManageSystemRule(CryptoRuleDefinition(), enable);

        internal static SystemFirewallRuleDefinition DhcpRuleDefinition()
            => ServiceAllowRule(
                DhcpRuleName,
                "Allows the DHCP Client (Dhcp) service to get an IP address from your router. Essential for network connectivity in Lockdown Mode.",
                "Dhcp",
                SystemFirewallRuleProtocol.Udp,
                "67",  // Remote
                "68"); // Local

        private bool ManageDhcpClientRule(bool enable) => ManageSystemRule(DhcpRuleDefinition(), enable);

        // DHCPv6 (UDP 546 -> 547) is served by the same Dhcp service on current Windows. IPv6-only
        // or dual-stack networks need it for addresses and DNS servers.
        internal static SystemFirewallRuleDefinition Dhcpv6RuleDefinition()
            => ServiceAllowRule(
                Dhcpv6RuleName,
                "Allows the DHCP Client (Dhcp) service to get IPv6 settings (DHCPv6). Needed on IPv6 networks in Lockdown Mode.",
                "Dhcp",
                SystemFirewallRuleProtocol.Udp,
                "547",  // Remote
                "546"); // Local

        private bool ManageDhcpv6ClientRule(bool enable) => ManageSystemRule(Dhcpv6RuleDefinition(), enable);

        // Windows Time keeps the clock right. A drifting clock breaks TLS certificate checks and
        // sign-ins over time, so Lockdown must not cut it off.
        internal static SystemFirewallRuleDefinition TimeSyncRuleDefinition()
            => ServiceAllowRule(
                NtpRuleName,
                "Allows Windows Time (W32Time) to synchronize the clock (NTP, UDP 123). A wrong clock breaks HTTPS certificate checks.",
                "W32Time",
                SystemFirewallRuleProtocol.Udp,
                "123", // Remote
                "*");  // Local

        private bool ManageTimeSyncRule(bool enable) => ManageSystemRule(TimeSyncRuleDefinition(), enable);

        // Windows decides "Internet access" vs "No Internet" by an HTTP probe sent from the
        // Network Location Awareness service. Without this rule, Lockdown makes Windows report
        // no network after every restart, and apps that trust that status refuse to go online.
        internal static SystemFirewallRuleDefinition NetworkStatusRuleDefinition()
            => ServiceAllowRule(
                NcsiRuleName,
                "Allows Windows Network Location Awareness (NlaSvc) to check Internet connectivity. Without it Windows reports 'No Internet' in Lockdown Mode.",
                "NlaSvc",
                SystemFirewallRuleProtocol.Tcp,
                "80,443", // Remote
                "*");     // Local

        private bool ManageNetworkStatusRule(bool enable) => ManageSystemRule(NetworkStatusRuleDefinition(), enable);

        /// <summary>
        /// Re-applies the system rules Lockdown depends on. Called at startup when Lockdown is
        /// already active, so installs that enabled Lockdown with an older version get rules
        /// added since then (and any that were deleted come back).
        /// </summary>
        public void EnsureLockdownPrerequisitesOnStartup()
        {
            try
            {
                PrepareLockdownPrerequisites(enableLockdown: true);
            }
            catch (InvalidOperationException ex)
            {
                activityLogger.LogException("EnsureLockdownPrerequisitesOnStartup", ex);
            }
        }

        #region Block All Traffic
        // Ported from upstream deminimis/minimalfirewall PR #186 (2f4b435, b0a3fa8, 98ef9e2, 568c3ab).
        // Block rules take precedence over allow rules in Windows Firewall, so two program-less
        // block rules cut all traffic without touching the user's rules or the default policy.

        internal static SystemFirewallRuleDefinition BlockAllRuleDefinition(SystemFirewallRuleDirection direction)
            => new(
                direction == SystemFirewallRuleDirection.Inbound ? BlockAllInboundRuleName : BlockAllOutboundRuleName,
                BlockAllDescription,
                ApplicationName: string.Empty,
                ServiceName: string.Empty,
                direction,
                SystemFirewallRuleAction.Block,
                SystemFirewallRuleProtocol.Any,
                RemotePorts: "*",
                LocalPorts: "*",
                Enabled: true);

        /// <summary>
        /// Last Block All state read or applied by this service. Cheap enough for the
        /// blocked-connection event path, which must not query the firewall per event.
        /// </summary>
        public bool IsBlockAllTrafficActive => _isBlockAllTrafficActive;

        /// <summary>
        /// Reads the live rules: Block All counts as on only when both rules exist, are enabled
        /// and have the expected shape. A rule that cannot be read counts as off.
        /// </summary>
        public bool IsBlockAllTrafficEnabled() => GetBlockAllTrafficState() == BlockAllTrafficState.On;

        /// <summary>
        /// Reads the live rules. Off only when neither Block All rule exists; On only when both
        /// are active; anything else (one rule left, a changed or unreadable rule) is Partial,
        /// because traffic may still be blocked in one direction.
        /// </summary>
        public BlockAllTrafficState GetBlockAllTrafficState()
        {
            SystemFirewallRuleState outbound =
                _systemRuleBackend.GetRuleState(BlockAllRuleDefinition(SystemFirewallRuleDirection.Outbound));
            SystemFirewallRuleState inbound =
                _systemRuleBackend.GetRuleState(BlockAllRuleDefinition(SystemFirewallRuleDirection.Inbound));

            BlockAllTrafficState state =
                outbound == SystemFirewallRuleState.Active && inbound == SystemFirewallRuleState.Active
                    ? BlockAllTrafficState.On
                    : outbound == SystemFirewallRuleState.Missing && inbound == SystemFirewallRuleState.Missing
                        ? BlockAllTrafficState.Off
                        : BlockAllTrafficState.Partial;

            _isBlockAllTrafficActive = state == BlockAllTrafficState.On;
            return state;
        }

        /// <summary>
        /// The tray click. Only a clean Off turns Block All on. When one rule is left over
        /// (Partial, the greyed check mark) the click removes what is left, so it can never add
        /// the missing direction and cut the network off completely. Returns the state read back
        /// from the firewall afterwards.
        /// </summary>
        public BlockAllTrafficState ToggleBlockAllTraffic()
        {
            bool enable = GetBlockAllTrafficState() == BlockAllTrafficState.Off;
            SetBlockAllTraffic(enable);
            return GetBlockAllTrafficState();
        }

        /// <summary>
        /// Turns Block All Traffic on or off. Returns true when the firewall ends up in the
        /// requested state. A failed enable removes any rule it created, so the user is never
        /// left with half of the block in place. A disable succeeds only when both rules are gone.
        /// </summary>
        public bool SetBlockAllTraffic(bool enable)
        {
            bool applied =
                ManageBlockAllRule(SystemFirewallRuleDirection.Outbound, enable) &
                ManageBlockAllRule(SystemFirewallRuleDirection.Inbound, enable);

            BlockAllTrafficState expected = enable ? BlockAllTrafficState.On : BlockAllTrafficState.Off;
            bool reachedState = applied && GetBlockAllTrafficState() == expected;
            if (reachedState)
            {
                activityLogger.LogChange("Block All Traffic", enable ? "Enabled" : "Disabled");
                return true;
            }

            if (enable)
            {
                ManageBlockAllRule(SystemFirewallRuleDirection.Outbound, enable: false);
                ManageBlockAllRule(SystemFirewallRuleDirection.Inbound, enable: false);
                GetBlockAllTrafficState();
            }

            ShowBlockAllMessage(
                enable
                    ? "Block All Traffic could not be fully enabled. Any partially created Block All rules were removed.\n\nCheck the log for details."
                    : "Block All Traffic could not be fully disabled. One of its rules may still exist.\n\nCheck the log for details.",
                "Block All Traffic");
            return false;
        }

        private bool ManageBlockAllRule(SystemFirewallRuleDirection direction, bool enable)
            => ManageSystemRule(BlockAllRuleDefinition(direction), enable);

        internal static bool IsBlockAllRuleName(string? name)
            => string.Equals(name, BlockAllOutboundRuleName, StringComparison.OrdinalIgnoreCase) ||
               string.Equals(name, BlockAllInboundRuleName, StringComparison.OrdinalIgnoreCase);

        protected virtual void ShowBlockAllMessage(string text, string caption)
            => SafeShowMessageBox(text, caption, MessageBoxButtons.OK, MessageBoxIcon.Error);
        #endregion

        // Thread-safe wrapper for MessageBox
        private static void SafeShowMessageBox(string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon)
        {
            if (Application.OpenForms.Count > 0 &&
                Application.OpenForms[0] is { } form)
            {
                if (form.InvokeRequired)
                {
                    form.Invoke(new Action(() => MessageBox.Show(form, text, caption, buttons, icon)));
                    return;
                }
            }
            MessageBox.Show(text, caption, buttons, icon);
        }

        protected virtual void ShowLockdownMessage(string text, string caption)
        {
            SafeShowMessageBox(text, caption, MessageBoxButtons.OK, MessageBoxIcon.Error);
        }

        protected virtual void ShowBatchCreationErrors(string text)
        {
            SafeShowMessageBox(text, "Batch Creation Errors", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }

        /// <summary>Returns true only when the requested Lockdown state was applied and verified (upstream hardening).</summary>
        public bool ToggleLockdown()
        {
            if (!FirewallPolicyGuard.TryGetToggleAction(
                    _policyBackend,
                    out var targetAction))
            {
                activityLogger.LogDebug("Toggle Lockdown aborted: the current firewall policy could not be read.");
                ShowLockdownMessage(
                    "The current Windows Firewall policy could not be read, so Lockdown was not changed.\n\n" +
                    "Check that the Windows Firewall service is running and that Minimal Firewall is running as Administrator.",
                    "Firewall State Unknown");
                return false;
            }

            bool newLockdownState = targetAction == FirewallOutboundAction.Block;
            var currentState = newLockdownState
                ? FirewallPolicyState.Allow
                : FirewallPolicyState.Block;

            activityLogger.LogDebug($"Toggling Lockdown. Current state: {(currentState == FirewallPolicyState.Block ? "Locked" : "Unlocked")}. New state: {(newLockdownState ? "Locked" : "Unlocked")}.");

            if (newLockdownState)
            {
                // The networking prerequisites must be installed before entering Lockdown,
                // but MUST remain installed until a requested unlock succeeds on all profiles.
                try
                {
                    PrepareLockdownPrerequisites(enableLockdown: true);
                }
                catch (InvalidOperationException ex)
                {
                    activityLogger.LogException("PrepareLockdownPrerequisites", ex);
                    ShowLockdownMessage(
                        "The system firewall rules could not be prepared, so Lockdown was not changed.\n\n" +
                        (string.IsNullOrWhiteSpace(ex.Message) ? "Check the Windows Firewall service and run Minimal Firewall as Administrator." : ex.Message),
                        "Lockdown Error");
                    return false;
                }

                try
                {
                    EnableLockdownAuditPolicy();
                }
                catch (Exception ex)
                {
                    activityLogger.LogException("EnableLockdownAuditPolicy", ex);
                    TryRestoreLockdownAuditPolicy();
                    TryRevertLockdownPrerequisites(newLockdownState);
                    ShowLockdownMessage(
                        "Windows Security Auditing could not be enabled, so Lockdown was not changed.\n\n" +
                        (string.IsNullOrWhiteSpace(ex.Message) ? "Check the audit policy permissions and any active Group Policy." : ex.Message),
                        "Lockdown Mode Failed");
                    return false;
                }
            }

            if (newLockdownState && !VerifyLockdownAuditPolicy())
            {
                ShowLockdownMessage(
                    "Failed to verify that Windows Security Auditing was enabled.\n\n" +
                    "The Lockdown dashboard will not be able to detect blocked connections.\n\n" +
                    "Potential Causes:\n" +
                    "1. A local or domain Group Policy is preventing this change.\n" +
                    "2. Other security software is blocking this action.\n\n" +
                    "The firewall's default policy will be set back to 'Allow' for safety.",
                    "Lockdown Mode Failed");

                var rollbackSucceeded = FirewallPolicyGuard.TrySetDefaultOutboundAction(
                    _policyBackend,
                    FirewallOutboundAction.Allow,
                    out var rollbackResult);

                if (!rollbackSucceeded)
                {
                    var rollbackSummary = rollbackResult?.DiagnosticSummary;
                    activityLogger.LogDebug(
                        string.IsNullOrWhiteSpace(rollbackSummary)
                            ? "Failed to revert outbound policy to Allow after audit failure."
                            : $"Failed to revert outbound policy to Allow after audit failure.\n{rollbackSummary}");

                    ShowLockdownMessage(
                        string.IsNullOrWhiteSpace(rollbackSummary)
                            ? "The firewall policy could not be set back to 'Allow'."
                            : "The firewall policy could not be set back to 'Allow'.\n\n" + rollbackSummary,
                        "Firewall Policy Error");
                }

                if (rollbackSucceeded)
                {
                    TryRestoreLockdownAuditPolicy();
                    TryRevertLockdownPrerequisites(newLockdownState);
                }
                else
                {
                    activityLogger.LogDebug("Retaining the temporary audit policy because the firewall rollback did not succeed.");
                }

                activityLogger.LogDebug("Lockdown Mode Failed: Could not enable audit policy.");
                return false;
            }

            // Tell Secure Profile first, so this change is not mistaken for an outside one.
            _lockdownGuard?.Expect(newLockdownState);

            var applySucceeded = FirewallPolicyGuard.TrySetDefaultOutboundAction(
                _policyBackend,
                targetAction,
                out var applyResult);

            if (!applySucceeded)
            {
                _lockdownGuard?.Expect(!newLockdownState);

                var applySummary = applyResult?.DiagnosticSummary;
                activityLogger.LogDebug(
                    string.IsNullOrWhiteSpace(applySummary)
                        ? "Failed to change default outbound policy."
                        : $"Failed to change default outbound policy.\n{applySummary}");

                bool safeToRemove = applyResult is { VerifiedAllowAfterFailure: true, RollbackIncomplete: false };
                string message = applyResult is null || applyResult.RollbackIncomplete
                    ? "The default outbound policy change failed and the previous policy could not be verified.\n\n"
                    : "The default outbound policy was not changed.\n\n";
                if (newLockdownState && !safeToRemove)
                {
                    message += "Networking rules were retained because Allow was not confirmed on all profiles.\n\n";
                }

                ShowLockdownMessage(
                    message + (string.IsNullOrWhiteSpace(applySummary)
                        ? "Failed to change the default outbound policy."
                        : applySummary),
                    "Lockdown Error");

                if (newLockdownState && safeToRemove)
                {
                    TryRevertLockdownPrerequisites(newLockdownState);
                    TryRestoreLockdownAuditPolicy();
                }
                else if (newLockdownState)
                {
                    activityLogger.LogDebug("Retaining prerequisites and audit policy because Allow was not verified on all profiles.");
                }

                return false;
            }

            if (!newLockdownState)
            {
                try
                {
                    PrepareLockdownPrerequisites(enableLockdown: false);
                }
                catch (InvalidOperationException ex)
                {
                    // The backend already verified Allow. Do not report Block or re-lock
                    // merely because removing a leftover MFW rule failed.
                    activityLogger.LogException("CleanupUnlockPrerequisites", ex);
                    ShowLockdownMessage(
                        "Lockdown was disabled, but some Minimal Firewall rules could not be removed. " +
                        "Check the activity log; remaining rules may still restrict traffic.",
                        "Lockdown Rule Cleanup");
                }
            }

            CompleteLockdownTransition(newLockdownState);
            return true;
        }

        protected virtual void PrepareLockdownPrerequisites(bool enableLockdown)
        {
            bool wslSupport = _wslSupportEnabled;
            // Every step runs even after one fails: a rule that could not be created must not
            // stop DHCP or DNS from being created, and a failed removal must not leave the
            // other rules behind.
            var steps = new (string Name, Func<bool> Apply)[]
            {
                (CryptoRuleName, () => ManageCryptoServiceRule(enableLockdown)),
                (DhcpRuleName, () => ManageDhcpClientRule(enableLockdown)),
                (Dhcpv6RuleName, () => ManageDhcpv6ClientRule(enableLockdown)),
                (NcsiRuleName, () => ManageNetworkStatusRule(enableLockdown)),
                (NtpRuleName, () => ManageTimeSyncRule(enableLockdown)),
                (DnsClientRuleName, () => ManageDnsClientRules(enableLockdown)),
                (KernelRuleName, () => ManageKernelRule(enableLockdown, wslSupport)),
                (WslRelayRuleName, () => ManageWslRelayRule(enableLockdown && wslSupport)),
                (SmbInternetBlockRuleName, () => ManageSmbInternetBlockRule(enableLockdown)),
            };

            var failed = new List<string>();
            foreach (var (name, apply) in steps)
            {
                if (!apply())
                {
                    failed.Add(name);
                }
            }

            if (failed.Count > 0)
            {
                throw new InvalidOperationException(
                    "These system firewall rules could not be " +
                    (enableLockdown ? "created or updated" : "removed") +
                    " for the requested Lockdown state:\n- " + string.Join("\n- ", failed));
            }
        }

        // Upstream hardening: a failed Lockdown toggle must leave the system rules (Crypto, DHCP, WSL)
        // in the state that matches the policy that is still in force.
        private void TryRevertLockdownPrerequisites(bool attemptedLockdownState)
        {
            try
            {
                PrepareLockdownPrerequisites(!attemptedLockdownState);
            }
            catch (InvalidOperationException ex)
            {
                activityLogger.LogException("Revert Lockdown prerequisites", ex);
            }
        }

        protected virtual void EnableLockdownAuditPolicy()
            => AdminTaskService.SetAuditPolicy(enable: true);

        protected virtual void RestoreLockdownAuditPolicy()
            => AdminTaskService.SetAuditPolicy(enable: false);

        private void TryRestoreLockdownAuditPolicy()
        {
            try
            {
                RestoreLockdownAuditPolicy();
            }
            catch (Exception ex)
            {
                activityLogger.LogException("RestoreLockdownAuditPolicy", ex);
            }
        }

        protected virtual bool VerifyLockdownAuditPolicy()
            => AdminTaskService.IsWfpConnectionAuditPolicyEnabled();

        protected virtual void CompleteLockdownTransition(bool lockdownEnabled)
        {
            if (lockdownEnabled)
            {
                eventListenerService.Start();
            }
            else
            {
                eventListenerService.Stop();
            }

            activityLogger.LogChange("Lockdown Mode", lockdownEnabled ? "Enabled" : "Disabled");
            if (!lockdownEnabled)
            {
                ReenableMfwRules();
                activityLogger.LogDebug("All MFW rules re-enabled upon disabling Lockdown mode.");
            }
        }

        // DNS Client (Dnscache). Every program depends on it, so it is part of the core set.
        internal static SystemFirewallRuleDefinition DnsClientUdpRuleDefinition()
            => ServiceAllowRule(
                DnsClientRuleName,
                "Allows Windows to resolve domain names. Essential for network connectivity in Lockdown Mode.",
                "Dnscache",
                SystemFirewallRuleProtocol.Udp,
                "53", "*");

        // TCP for DoH (443), DoT (853), and TCP/53 fallback
        internal static SystemFirewallRuleDefinition DnsClientTcpRuleDefinition()
            => ServiceAllowRule(
                DnsClientTcpRuleName,
                "Allows the DNS Client (Dnscache) to use DNS-over-HTTPS, DNS-over-TLS, and TCP DNS fallback.",
                "Dnscache",
                SystemFirewallRuleProtocol.Tcp,
                "53,443,853", "*");

        private bool ManageDnsClientRules(bool enable)
        {
            bool udp = ManageSystemRule(DnsClientUdpRuleDefinition(), enable);
            bool tcp = ManageSystemRule(DnsClientTcpRuleDefinition(), enable);
            return udp && tcp;
        }

        /// <summary>
        /// The System process (PID 4) sends kernel traffic: SMB/NetBIOS file sharing, IPv6
        /// neighbour discovery and the NAT that WSL2/Hyper-V use. By default it only reaches the
        /// local subnet. Only with WSL support on may it reach any address.
        /// </summary>
        internal static SystemFirewallRuleDefinition KernelRuleDefinition(bool wslSupport)
            => new(
                KernelRuleName,
                wslSupport
                    ? "Allows the System process (PID 4) to reach any address, for WSL2/Hyper-V NAT traffic. SMB to the Internet stays blocked by a separate rule."
                    : "Allows the System process (PID 4) to reach the local subnet (file sharing, IPv6 neighbour discovery). Turn on WSL2/Hyper-V support in Settings if WSL needs Internet access.",
                ApplicationName: "System",
                ServiceName: string.Empty,
                SystemFirewallRuleDirection.Outbound,
                SystemFirewallRuleAction.Allow,
                SystemFirewallRuleProtocol.Any,
                RemotePorts: "*",
                LocalPorts: "*",
                Enabled: true,
                RemoteAddresses: wslSupport ? "*" : "LocalSubnet");

        private bool ManageKernelRule(bool enable, bool wslSupport)
            => ManageSystemRule(KernelRuleDefinition(wslSupport), enable);

        // Internet Connection Sharing relays WSL2/Hyper-V traffic. Only needed with WSL support on;
        // otherwise the rule is removed so SharedAccess gets no blanket allow.
        internal static SystemFirewallRuleDefinition WslRelayRuleDefinition()
            => ServiceAllowRule(
                WslRelayRuleName,
                "Allows Internet Connection Sharing for WSL2/Hyper-V.",
                "SharedAccess",
                SystemFirewallRuleProtocol.Any,
                "*", "*");

        private bool ManageWslRelayRule(bool enable) => ManageSystemRule(WslRelayRuleDefinition(), enable);

        /// <summary>
        /// Blocks SMB and NetBIOS session traffic (TCP 445/139) to public addresses. A link such as
        /// file://attacker.example/share would otherwise make Windows send the user's NTLM hash to
        /// that server. Block rules win over allow rules, so this holds even with WSL support on.
        /// </summary>
        internal static SystemFirewallRuleDefinition SmbInternetBlockRuleDefinition()
            => new(
                SmbInternetBlockRuleName,
                "Blocks SMB/NetBIOS (TCP 445, 139) to Internet addresses so Windows cannot leak NTLM credentials to remote servers. Local network and private VPN shares are not affected.",
                ApplicationName: string.Empty,
                ServiceName: string.Empty,
                SystemFirewallRuleDirection.Outbound,
                SystemFirewallRuleAction.Block,
                SystemFirewallRuleProtocol.Tcp,
                RemotePorts: "139,445",
                LocalPorts: "*",
                Enabled: true,
                RemoteAddresses: InternetRemoteAddresses);

        private bool ManageSmbInternetBlockRule(bool enable)
            => ManageSystemRule(SmbInternetBlockRuleDefinition(), enable);

        public void ProcessPendingConnection(PendingConnectionViewModel pending, string decision, TimeSpan duration = default, bool trustPublisher = false)
        {
            if (pending == null) return;
            activityLogger.LogDebug($"Processing Pending Connection for '{pending.AppPath}'. Decision: {decision}, Duration: {duration}, Trust Publisher: {trustPublisher}");
            var shortSnoozeDuration = TimeSpan.FromSeconds(10);
            var longSnoozeDuration = TimeSpan.FromMinutes(2);
            // Never widen a local-network-only decision by trusting the publisher everywhere.
            trustPublisher &= AllowsPublisherTrust(decision);
            if (trustPublisher &&
                SignatureValidationService.TryGetTrustedSignerIdentity(pending.AppPath, out var signerIdentity)
                && signerIdentity != null)
            {
                _whitelistService.AddTrustedCertificate(
                    signerIdentity.Sha256Thumbprint,
                    signerIdentity.DisplayName,
                    signerIdentity.Subject);
                activityLogger.LogChange(
                    "Publisher Whitelisted",
                    $"Signer certificate for '{signerIdentity.DisplayName}' (SHA-256 {signerIdentity.Sha256Thumbprint}) was added to the whitelist.");
            }
            else if (trustPublisher)
            {
                activityLogger.LogDebug($"[Warning] Attempted to trust publisher for '{pending.AppPath}', but no publisher information could be extracted.");
            }

            eventListenerService.ClearPendingNotification(pending.AppPath, pending.Direction);

            // A shared svchost runs many services and Windows does not say which one connected.
            // Rules are only created for the services the user picked.
            bool createsRule = decision is "Allow" or LocalNetworkAllowDecision or "Block" or "TemporaryAllow";
            if (createsRule && SharedServiceHost.HasUnknownServices(pending))
            {
                eventListenerService.SnoozeNotificationsForApp(pending.AppPath, shortSnoozeDuration);
                CreateServiceHostEndpointRule(pending, decision, duration);
                return;
            }

            if (createsRule && pending.AccountChosen)
            {
                eventListenerService.SnoozeNotificationsForApp(pending.AppPath, shortSnoozeDuration);
                CreateServiceAccountRule(pending, decision, duration);
                if (!pending.ServicesConfirmed)
                {
                    return;
                }
            }

            if (createsRule && !string.IsNullOrEmpty(pending.ServiceName) &&
                SharedServiceHost.ServicesForDecision(pending).Count == 0)
            {
                throw new InvalidOperationException(
                    $"'{decision}' was not applied: svchost.exe is shared by several services ({pending.ServiceName}) and none was chosen.");
            }

            switch (decision)
            {
                case "Allow":
                case LocalNetworkAllowDecision:
                case "Block":
                    eventListenerService.SnoozeNotificationsForApp(pending.AppPath, shortSnoozeDuration);
                    string action = (decision == "Block" ? "Block" : "Allow") + " (" + pending.Direction + ")";
                    string remoteAddresses = RemoteAddressesForDecision(decision);
                    if (!string.IsNullOrEmpty(pending.ServiceName))
                    {
                        foreach (var serviceName in SharedServiceHost.ServicesForDecision(pending))
                        {
                            ApplyServiceRuleChange(serviceName, action, pending.AppPath, remoteAddresses);
                        }
                    }
                    else if (!string.IsNullOrEmpty(pending.AppPath))
                    {
                        ApplyApplicationRuleChange([pending.AppPath], action, remoteAddresses: remoteAddresses);
                    }
                    break;
                case "TemporaryAllow":
                    eventListenerService.SnoozeNotificationsForApp(pending.AppPath, shortSnoozeDuration);
                    CreateTemporaryAllowRule(pending.AppPath, pending.ServiceName, pending.Direction, duration);
                    break;

                case "Ignore":
                    var ignoreDuration = duration > TimeSpan.Zero ? duration : longSnoozeDuration;
                    eventListenerService.SnoozeNotificationsForApp(pending.AppPath, ignoreDuration);
                    activityLogger.LogDebug($"Ignored Connection for {ignoreDuration}: {pending.Direction} for {pending.AppPath}");
                    break;
            }
        }

        /// <summary>
        /// For services that act for the signed-in account. Windows checks their connections against
        /// that account and ignores rules for the service name, so the rule names the account.
        /// </summary>
        private void CreateServiceAccountRule(PendingConnectionViewModel pending, string decision, TimeSpan duration)
        {
            int protocol = int.TryParse(pending.Protocol, out int parsedProtocol) ? parsedProtocol : ProtocolTypes.Any.Value;
            if (!SharedServiceHost.IsServiceHost(pending.AppPath) || pending.Direction != nameof(Directions.Outgoing) ||
                protocol is not (6 or 17) || string.IsNullOrWhiteSpace(pending.RemotePort))
            {
                throw new InvalidOperationException($"'{decision}' was not applied: an account rule needs an outgoing TCP or UDP connection of svchost.exe.");
            }

            bool block = decision == "Block";
            string account = GetAccountCondition();
            string ports = protocol == 6 && pending.RemotePort is ("80" or "443") ? "80,443" : pending.RemotePort;
            string protocolName = protocol == 6 ? "TCP" : "UDP";

            var rule = new AdvancedRuleViewModel
            {
                Name = $"MFW - svchost for my account - Out - {protocolName} {ports.Replace(",", "+")}",
                Description = "Covers Windows services only while they act for one Windows account.",
                IsEnabled = true,
                Grouping = MFWConstants.MainRuleGroup,
                Status = block ? "Block" : "Allow",
                Direction = Directions.Outgoing,
                Protocol = protocol,
                ApplicationName = pending.AppPath,
                LocalUser = account,
                LocalPorts = "*",
                RemotePorts = ports,
                LocalAddresses = "*",
                RemoteAddresses = RemoteAddressesForDecision(decision),
                Profiles = "All",
                Type = RuleType.Advanced,
                InterfaceTypes = "All"
            };

            if (decision == "TemporaryAllow")
            {
                GrantTemporaryRules(duration, [($"{TemporaryRulePrefix}svchost for my account - Out - {protocolName}", (name, description) =>
                {
                    (rule.Name, rule.Description) = (name, description);
                    CreateSingleAdvancedRule(rule, "All", "");
                })]);
            }
            else
            {
                // A decision replaces the previous one; a Block left behind would win over the Allow.
                var previous = GetAllRuleSnapshots().Where(existing => existing.Name == rule.Name && existing.LocalUser == account &&
                    existing.Grouping == rule.Grouping && existing.IsAllow == block).ToList();
                CreateSingleAdvancedRule(rule, "All", "");
                if (previous.Count > 0)
                {
                    var deletion = _ruleLifecycleBackend.DeleteExactRules(previous);
                    if (!deletion.Succeeded)
                    {
                        LogLifecycleFailure(deletion, "Could not remove the previous account rule.");
                        throw new InvalidOperationException($"The previous rule '{rule.Name}' could not be removed. {deletion.Error}", deletion.Exception);
                    }
                }
            }

            activityLogger.LogChange("Service Account Rule Created", $"{decision} for svchost.exe acting for the signed-in account, {protocolName} {ports}.");
        }

        /// <summary>
        /// For an svchost.exe whose services could not be read. No service can be named, and a rule for
        /// the program alone would cover every service, so the rule only covers this one endpoint.
        /// </summary>
        private void CreateServiceHostEndpointRule(PendingConnectionViewModel pending, string decision, TimeSpan duration)
        {
            if (string.IsNullOrWhiteSpace(pending.RemoteAddress))
            {
                throw new InvalidOperationException(
                    $"'{decision}' was not applied to '{pending.AppPath}': neither its services nor the remote address are known.");
            }

            bool temporary = decision == "TemporaryAllow";
            bool block = decision == "Block";
            ParseActionString($"{(block ? "Block" : "Allow")} ({pending.Direction})", out _, out Directions direction);
            bool incoming = direction == Directions.Incoming;
            int protocol = int.TryParse(pending.Protocol, out int parsedProtocol) ? parsedProtocol : ProtocolTypes.Any.Value;

            // Only TCP and UDP rules have ports. The fixed port is ours for incoming, theirs for outgoing.
            string port = incoming ? pending.LocalPort : pending.RemotePort;
            port = protocol is 6 or 17 && !string.IsNullOrWhiteSpace(port) ? port : "*";
            string directionName = incoming ? "In" : "Out";
            string name = temporary
                ? $"{TemporaryRulePrefix}svchost - {directionName} - {Guid.NewGuid()}"
                : $"MFW - svchost.exe - {directionName} - {pending.RemoteAddress}:{port}";

            void Write(string actualName, string description) => CreateSingleAdvancedRule(new AdvancedRuleViewModel
            {
                Name = actualName,
                Description = description,
                IsEnabled = true,
                Grouping = MFWConstants.MainRuleGroup,
                Status = block ? "Block" : "Allow",
                Direction = direction,
                Protocol = protocol,
                ApplicationName = pending.AppPath,
                ServiceName = "",
                LocalPorts = incoming ? port : "*",
                RemotePorts = incoming ? "*" : port,
                LocalAddresses = "*",
                RemoteAddresses = decision == LocalNetworkAllowDecision ? LocalSubnetRemoteAddress : pending.RemoteAddress,
                Profiles = "All",
                Type = RuleType.Advanced,
                InterfaceTypes = "All",
                IcmpTypesAndCodes = ""
            }, "All", "");

            if (temporary)
            {
                GrantTemporaryRules(duration, [(name, Write)]);
            }
            else
            {
                Write(name, "Limited to one remote address because the Windows service was unknown.");
            }

            activityLogger.LogChange("Service Host Rule Created", $"{decision} for svchost.exe, {pending.RemoteAddress}:{port} only.");
        }

        public void ReenableMfwRules()
        {
            var result = _ruleQueryBackend.EnableMfwRules();
            if (!result.Succeeded)
            {
                LogQueryFailure(result, "ReenableMfwRules failed.");
                return;
            }

            LogRuleFailures(result, "Enable rule");
        }

        /// <summary>How long to wait before deleting an expired temporary rule again after a failure.</summary>
        internal TimeSpan TemporaryRuleRetryDelay { get; set; } = TimeSpan.FromMinutes(1);

        private void SetupRuleTimer(string ruleName, TimeSpan duration)
        {
            if (_disposed)
            {
                return;
            }

            // Armed only once it is registered, so a due rule cannot expire before its timer is known.
            var timer = new System.Threading.Timer(_ => ExpireTemporaryRule(ruleName), null, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
            // Re-arming a rule must not leak the timer it replaces.
            _temporaryRuleTimers.AddOrUpdate(ruleName, timer, (_, previous) =>
            {
                previous.Dispose();
                return timer;
            });
            timer.Change(duration < TimeSpan.Zero ? TimeSpan.Zero : duration, Timeout.InfiniteTimeSpan);
        }

        private void ExpireTemporaryRule(string ruleName)
        {
            try
            {
                var result = DeleteOwnedTemporaryRules([ruleName]);
                if (result.Succeeded)
                {
                    _temporaryRuleManager.Remove(ruleName);
                    if (_temporaryRuleTimers.TryRemove(ruleName, out var timer))
                    {
                        timer.Dispose();
                    }
                    activityLogger.LogDebug($"Temporary rule {ruleName} expired and was removed.");
                    return;
                }

                LogLifecycleFailure(result, $"Deleting temporary rule {ruleName} failed; trying again in {TemporaryRuleRetryDelay}.");
            }
            catch (Exception ex)
            {
                activityLogger.LogException($"Deleting temporary rule {ruleName}", ex);
            }

            // The rule still grants access after its time: keep its record and keep trying.
            SetupRuleTimer(ruleName, TemporaryRuleRetryDelay);
        }

        private void CreateTemporaryAllowRule(string appPath, string serviceName, string direction, TimeSpan duration)
        {
            if (!ParseActionString($"Allow ({direction})", out Actions parsedAction, out Directions parsedDirection))
            {
                return;
            }

            if (string.IsNullOrWhiteSpace(appPath) && string.IsNullOrWhiteSpace(serviceName))
                throw new InvalidOperationException("Temporary application rules need an application or a service.");

            string baseName = !string.IsNullOrEmpty(serviceName) ? serviceName.Split(',')[0].Trim() : Path.GetFileNameWithoutExtension(appPath);
            var writes = new List<(string Name, Action<string, string> Write)>();
            if (!string.IsNullOrEmpty(serviceName))
            {
                foreach (string service in SharedServiceHost.SplitServices(serviceName))
                {
                    ProcessTcpAndUdpRules(parsedDirection, (dir, proto, suffix) =>
                    {
                        string dirStr = dir == Directions.Incoming ? "In" : "Out";
                        string name = $"{TemporaryRulePrefix}{service} - {dirStr}{suffix}";
                        writes.Add((name, (actualName, marker) => BuildAndCreateRule(actualName, marker, MFWConstants.MainRuleGroup,
                            dir, parsedAction, proto, appPath, service, RuleType.Service)));
                    });
                }
            }
            else
            {
                string name = $"{TemporaryRulePrefix}{baseName} - {direction}";
                writes.Add((name, (actualName, marker) => CreateApplicationRule(actualName, appPath, parsedDirection, parsedAction, ProtocolTypes.Any.Value, marker)));
            }

            GrantTemporaryRules(duration, writes);
            activityLogger.LogChange("Temporary Rule Created", $"Allowed {baseName} for {duration.TotalMinutes} minutes.");
        }

        // A single, independently expiring grant owns all of its protocol/direction rules.
        // Register before the first native write; no app path, service or display name becomes task input.
        internal void GrantTemporaryRules(TimeSpan duration, IReadOnlyList<(string Name, Action<string, string> Write)> rules)
        {
            if (rules.Count == 0 || duration <= TimeSpan.Zero || duration.TotalMilliseconds >= uint.MaxValue)
                throw new InvalidOperationException("A temporary allowance needs rules and a valid positive duration.");

            Guid grant = Guid.NewGuid();
            DateTime deadline = DateTime.UtcNow.Add(duration);
            string marker = TemporaryGrantExpiryDefinition.Marker(grant);
            var attempted = new List<string>();
            try
            {
                ArmTemporaryExpiry(grant, deadline, () =>
                {
                    foreach (var (stem, write) in rules)
                    {
                        if (DateTime.UtcNow >= deadline)
                            throw new InvalidOperationException("Temporary allowance expired before setup completed.");

                        string name = stem + TemporaryGrantExpiryDefinition.NameSuffix(grant);
                        attempted.Add(name); // Include a native write that changed state and then failed.
                        write(name, marker);
                        if (!_temporaryRuleManager.Add(name, deadline))
                            throw new InvalidOperationException("The temporary rule expiry could not be saved.");
                    }
                    if (DateTime.UtcNow >= deadline)
                        throw new InvalidOperationException("Temporary allowance expired during setup.");

                    foreach (string name in attempted)
                        SetupRuleTimer(name, deadline - DateTime.UtcNow);
                });
            }
            catch
            {
                if (attempted.Count != 0)
                {
                    var rollback = DeleteOwnedTemporaryRules(attempted, marker);
                    if (rollback.Succeeded)
                    {
                        foreach (string name in attempted)
                        {
                            _temporaryRuleManager.Remove(name);
                            if (_temporaryRuleTimers.TryRemove(name, out var timer)) timer.Dispose();
                        }
                    }
                    else
                    {
                        LogLifecycleFailure(rollback, "Could not roll back the temporary allowance; cleanup remains armed.");
                        foreach (string name in attempted) SetupRuleTimer(name, TemporaryRuleRetryDelay);
                    }
                }
                throw;
            }
        }

        private void ProcessForeignRule(FirewallRuleChange change, bool enable, string logAction)
        {
            if (change.Rule is { Name: string ruleName })
            {
                var result = enable
                    ? _ruleLifecycleBackend.EnableByName(ruleName)
                    : _ruleLifecycleBackend.DisableByName(ruleName);

                if (!result.Succeeded)
                {
                    LogLifecycleFailure(result, $"Foreign Rule {logAction} failed for '{ruleName}'.");
                    return;
                }

                activityLogger.LogChange($"Foreign Rule {logAction}", ruleName);
                activityLogger.LogDebug($"Sentry: {logAction} foreign rule '{ruleName}'");
            }
        }

        public void AcceptForeignRule(FirewallRuleChange change) =>
            ProcessForeignRule(change, true, "Accepted");
        public void EnableForeignRule(FirewallRuleChange change) =>
            ProcessForeignRule(change, true, "Enabled");
        public void DisableForeignRule(FirewallRuleChange change) =>
            ProcessForeignRule(change, false, "Disabled");


        public void DeleteForeignRule(FirewallRuleChange change)
        {
            if (change.Rule is { Name: string ruleName })
            {
                activityLogger.LogDebug($"Sentry: Deleting foreign rule '{ruleName}'");
                DeleteAdvancedRules([change.Rule]);
            }
        }

        public void SetGroupEnabledState(string groupName, bool isEnabled)
        {
            var result = _ruleQueryBackend.SetGroupEnabled(groupName, isEnabled);
            if (!result.Succeeded)
            {
                LogQueryFailure(result, $"SetGroupEnabledState failed for group '{groupName}'.");
                return;
            }

            LogRuleFailures(result, "SetGroupEnabledState for rule");
            activityLogger.LogChange("Group State Changed", $"Group '{groupName}' {(isEnabled ? "Enabled" : "Disabled")}");
        }

        public void AcceptAllForeignRules(List<FirewallRuleChange> changes)
        {
            if (changes == null || changes.Count == 0)
            {
                return;
            }

            int accepted = 0;
            foreach (var change in changes)
            {
                if (change?.Rule?.Name is not null)
                {
                    ProcessForeignRule(change, true, "Accepted");
                    accepted++;
                }
            }

            if (accepted != 0)
            {
                activityLogger.LogDebug($"Sentry: Accepted all {accepted} foreign rules.");
            }
        }

        // Validate while the old definitions still exist, and repeat on the serialized
        // worker. A display name is not a native rule identifier.
        internal IReadOnlyList<FirewallRuleSnapshot> ValidateAdvancedRuleEdit(
            IReadOnlyList<AdvancedRuleViewModel> previous, AdvancedRuleViewModel updated)
        {
            if (previous.Count == 0 || previous.Any(r => string.IsNullOrWhiteSpace(r.Name)))
                throw new InvalidOperationException("The original rule could not be identified. Refresh and try again.");
            if (previous.Any(FirewallRuleCreationMapper.HasPackageScope) || FirewallRuleCreationMapper.HasPackageScope(updated))
                throw new NotSupportedException(FirewallRuleCreationMapper.PackageScopeUnavailable);
            if (previous.Any(TemporaryGrantGuard.IsReserved) || TemporaryGrantGuard.IsReserved(updated))
                throw new InvalidOperationException(TemporaryGrantGuard.Message);

            const Directions both = Directions.Incoming | Directions.Outgoing;
            if (string.IsNullOrWhiteSpace(updated.Name) || updated.Direction == 0 ||
                (updated.Direction & ~both) != 0 || updated.Status is not ("Allow" or "Block"))
                throw new ArgumentException("Invalid rule name, action or direction.");
            FirewallRuleCreationMapper.MapProtocol(updated.Protocol);
            FirewallRuleCreationMapper.ParseProfiles(updated.Profiles);
            string path = PathResolver.NormalizePath(updated.ApplicationName);
            if (!string.IsNullOrEmpty(path) && !PathResolver.IsKernelProgram(path) &&
                !File.Exists(path) && !path.Contains("WindowsApps", StringComparison.OrdinalIgnoreCase) &&
                !path.Contains("SystemApps", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("The replacement program is no longer available. Existing rules are unchanged.");

            var snapshot = _ruleQueryBackend.GetAllRuleSnapshots();
            if (!snapshot.Succeeded || snapshot.Value is null || snapshot.RuleFailures.Count != 0)
                throw new InvalidOperationException("Could not read a complete firewall inventory. Existing rules are unchanged.");

            static bool Reserved(FirewallRuleSnapshot rule) =>
                FirewallPackageScope.HasScope(rule) || TemporaryGrantGuard.IsReserved(rule.Name, rule.Description);
            var names = previous.Select(r => r.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var originals = snapshot.Value.Where(r => names.Contains(r.Name)).ToList();
            if (originals.Count != names.Count || names.Count != previous.Count ||
                originals.GroupBy(r => r.Name, StringComparer.OrdinalIgnoreCase).Any(g => g.Count() != 1) ||
                originals.Any(Reserved))
                throw new InvalidOperationException("The selected names are ambiguous, missing or protected. Refresh and try again. Existing rules are unchanged.");
            foreach (var oldRule in previous)
            {
                var current = originals.Single(r => string.Equals(r.Name, oldRule.Name, StringComparison.OrdinalIgnoreCase));
                if (!oldRule.HasSameSettings(FirewallDataService.CreateAdvancedRuleViewModel(current)))
                    throw new InvalidOperationException("A selected rule changed since it was loaded. Refresh and try again.");
            }

            string newName = updated.Name.StartsWith("MFW - ", StringComparison.OrdinalIgnoreCase) ? updated.Name : "MFW - " + updated.Name;
            foreach (var direction in new[] { Directions.Incoming, Directions.Outgoing })
            {
                if (!updated.Direction.HasFlag(direction)) continue;
                string suffix = updated.Direction == both ? $" - {direction}" : "";
                string name = newName.EndsWith(suffix) ? newName : newName + suffix;
                if (TemporaryGrantGuard.IsReserved(name, updated.Description) ||
                    snapshot.Value.Any(r => Reserved(r) && string.Equals(r.Name, name, StringComparison.OrdinalIgnoreCase)))
                    throw new InvalidOperationException("The replacement name matches a protected rule. Existing rules are unchanged.");
            }

            // An Allow edit also removes general block rules for the target executable.
            // Refuse before deleting the selected rules if that could touch a protected rule.
            if (updated.Status == "Allow" && !string.IsNullOrWhiteSpace(path))
            {
                var matchingNames = snapshot.Value.Where(r => string.Equals(PathResolver.NormalizePath(r.ApplicationName),
                        path, StringComparison.OrdinalIgnoreCase)).Select(r => r.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
                if (snapshot.Value.Any(r => matchingNames.Contains(r.Name) && Reserved(r)))
                    throw new InvalidOperationException("The replacement target matches a protected package or temporary allowance. Existing rules are unchanged.");
            }

            return originals;
        }

        internal void ReplaceAdvancedRules(IReadOnlyList<AdvancedRuleViewModel> previous, AdvancedRuleViewModel updated)
        {
            var originals = ValidateAdvancedRuleEdit(previous, updated);
            new VerifiedRuleReplacement(_ruleQueryBackend, _ruleLifecycleBackend, _ruleCreationBackend).Apply(originals, updated);
            activityLogger.LogChange("Advanced Rule Replaced", updated.Name);
        }

        public void CreateAdvancedRule(AdvancedRuleViewModel vm, string interfaceTypes, string icmpTypesAndCodes)
        {
            if (vm == null)
            {
                return;
            }

            if (TemporaryGrantGuard.IsReserved(vm)) throw new InvalidOperationException(TemporaryGrantGuard.Message);
            if (FirewallRuleCreationMapper.HasPackageScope(vm))
                throw new NotSupportedException(FirewallRuleCreationMapper.PackageScopeUnavailable);

            // MFW prefix to protect custom rules
            if (!string.IsNullOrWhiteSpace(vm.Name) && !vm.Name.StartsWith("MFW - ", StringComparison.OrdinalIgnoreCase))
            {
                vm.Name = $"MFW - {vm.Name}";
            }

            if (!string.IsNullOrWhiteSpace(vm.ApplicationName))
            {
                vm.ApplicationName = PathResolver.NormalizePath(vm.ApplicationName);
                // The kernel ("System") is a program name, not a file: there is nothing to check on disk.
                if (!PathResolver.IsKernelProgram(vm.ApplicationName) &&
                    !File.Exists(vm.ApplicationName) && !vm.ApplicationName.Contains("WindowsApps", StringComparison.OrdinalIgnoreCase) && !vm.ApplicationName.Contains("SystemApps", StringComparison.OrdinalIgnoreCase))
                {
                    activityLogger.LogDebug($"[Validation] Aborted creating advanced rule due to non-existent path: {vm.ApplicationName}");
                    throw new InvalidOperationException($"The program no longer exists: {vm.ApplicationName}");
                }
            }

            if (vm.Status == "Allow" && !string.IsNullOrWhiteSpace(vm.ApplicationName))
            {
                var inventory = VerifyUnscopedMutationTargets(r => string.Equals(PathResolver.NormalizePath(r.ApplicationName),
                    vm.ApplicationName, StringComparison.OrdinalIgnoreCase));
                DeleteGeneralBlockRules(vm.ApplicationName, inventory);
            }

            // API: rule must have exactly one direction, must create two rules if user selects "both" 
            var directionsToCreate = new List<Directions>();
            if (vm.Direction.HasFlag(Directions.Incoming))
            {
                directionsToCreate.Add(Directions.Incoming);
            }

            if (vm.Direction.HasFlag(Directions.Outgoing))
            {
                directionsToCreate.Add(Directions.Outgoing);
            }

            List<int> protocolsToCreate = [vm.Protocol];

            var errors = new List<string>();
            int successCount = 0;

            // Execute Batch
            foreach (var direction in directionsToCreate)
            {
                foreach (var protocol in protocolsToCreate)
                {
                    var ruleVm = new AdvancedRuleViewModel
                    {
                        Name = vm.Name,
                        Status = vm.Status,
                        IsEnabled = vm.IsEnabled,
                        Description = vm.Description,
                        Grouping = vm.Grouping,
                        ApplicationName = vm.ApplicationName,
                        ServiceName = vm.ServiceName,
                        LocalPorts = vm.LocalPorts,
                        RemotePorts = vm.RemotePorts,
                        LocalAddresses = vm.LocalAddresses,
                        RemoteAddresses = vm.RemoteAddresses,
                        Profiles = vm.Profiles,
                        Type = vm.Type,
                        LocalAppPackageId = vm.LocalAppPackageId,
                        LocalUser = vm.LocalUser,
                        Direction = direction,
                        Protocol = protocol,
                        InterfaceTypes = vm.InterfaceTypes,
                        IcmpTypesAndCodes = vm.IcmpTypesAndCodes
                    };

                    string nameSuffix = "";

                    if (directionsToCreate.Count > 1)
                    {
                        nameSuffix += $" - {direction}";
                    }

                    if (protocolsToCreate.Count > 1)
                    {
                        nameSuffix += (protocol == ProtocolTypes.TCP.Value) ? " - TCP" : " - UDP";
                    }

                    if (!ruleVm.Name.EndsWith(nameSuffix))
                    {
                        ruleVm.Name += nameSuffix;
                    }

                    try
                    {
                        CreateSingleAdvancedRule(ruleVm, interfaceTypes, icmpTypesAndCodes);
                        successCount++;
                    }
                    catch (Exception ex)
                    {
                        errors.Add($"Rule '{ruleVm.Name}': {ex.Message}");
                    }
                }
            }

            if (errors.Count > 0)
            {
                string msg = $"Created {successCount} rules successfully.\n\nFailed to create {errors.Count} rules:\n" + string.Join("\n", errors.Take(5));
                if (errors.Count > 5)
                {
                    msg += $"\n...and {errors.Count - 5} more.";
                }

                ShowBatchCreationErrors(msg);
            }
        }

        private void CreateSingleAdvancedRule(AdvancedRuleViewModel vm, string interfaceTypes, string icmpTypesAndCodes)
            => _ruleMutationCoordinator.CreateSingleAdvancedRule(vm, interfaceTypes, icmpTypesAndCodes);

        public static bool ParseActionString(string action, out Actions parsedAction, out Directions parsedDirection)
        {
            parsedAction = Actions.Allow;
            parsedDirection = 0;
            if (string.IsNullOrEmpty(action))
            {
                return false;
            }

            parsedAction = action.StartsWith("Allow", StringComparison.OrdinalIgnoreCase) ? Actions.Allow : Actions.Block;
            if (action.Contains("(All)"))
            {
                parsedDirection = Directions.Incoming |
                Directions.Outgoing;
            }
            else
            {
                if (action.Contains("Inbound") || action.Contains("Incoming"))
                {
                    parsedDirection |= Directions.Incoming;
                }
                if (action.Contains("Outbound") || action.Contains("Outgoing"))
                {
                    parsedDirection |= Directions.Outgoing;
                }
            }

            if (parsedDirection == 0)
            {
                parsedDirection = Directions.Outgoing;
            }

            return true;
        }

        private static void ApplyRuleAction(string appName, string action, Action<string, Directions, Actions> createRule)
        {
            if (!ParseActionString(action, out Actions parsedAction, out Directions parsedDirection))
            {
                return;
            }

            ApplyRuleAction(appName, parsedAction, parsedDirection, createRule);
        }

        private static void ApplyRuleAction(string appName, Actions parsedAction, Directions parsedDirection, Action<string, Directions, Actions> createRule)
        {
            bool bothDirs = parsedDirection.HasFlag(Directions.Incoming) && parsedDirection.HasFlag(Directions.Outgoing);

            if (parsedDirection.HasFlag(Directions.Incoming))
            {
                createRule(bothDirs ? $"{appName} - Inbound" : appName, Directions.Incoming, parsedAction);
            }
            if (parsedDirection.HasFlag(Directions.Outgoing))
            {
                createRule(bothDirs ? $"{appName} - Outbound" : appName, Directions.Outgoing, parsedAction);
            }
        }

        // Upstream PR #190: "Allow Local Network Only" from the connection popup.
        // LocalSubnet is the Windows Firewall keyword for the addresses of the connected subnets.
        internal const string LocalNetworkAllowDecision = "AllowLocalNetwork";
        internal const string LocalSubnetRemoteAddress = "LocalSubnet";
        private const string AnyRemoteAddress = "*";

        internal static string RemoteAddressesForDecision(string? decision)
            => decision == LocalNetworkAllowDecision ? LocalSubnetRemoteAddress : AnyRemoteAddress;

        // Trusting a publisher allows its apps everywhere, which would defeat a local-network-only rule.
        internal static bool AllowsPublisherTrust(string? decision)
            => decision != LocalNetworkAllowDecision;

        private void BuildAndCreateRule(string name, string description, string grouping, Directions direction, Actions action, int protocol, string appPath, string serviceName, RuleType ruleType, string remoteAddresses = AnyRemoteAddress)
        {
            // MFW prefix to protect against OS overwrites
            string safeName = (name ?? string.Empty).StartsWith("MFW - ", StringComparison.OrdinalIgnoreCase) ?
                (name ?? string.Empty) : $"MFW - {name}";

            var vm = new AdvancedRuleViewModel
            {
                Name = safeName,
                Description = description,
                IsEnabled = true,
                Grouping = grouping,
                Status = action == Actions.Allow ? "Allow" : "Block",
                Direction = direction,
                Protocol = protocol,
                ApplicationName = appPath ?? "",
                ServiceName = serviceName ?? "",
                LocalPorts = "*",
                RemotePorts = "*",
                LocalAddresses = "*",
                RemoteAddresses = string.IsNullOrWhiteSpace(remoteAddresses) ? AnyRemoteAddress : remoteAddresses,
                Profiles = "All",
                Type = ruleType,
                InterfaceTypes = "All",
                IcmpTypesAndCodes = ""
            };

            CreateSingleAdvancedRule(vm, "All", "");
        }

        private void CreateApplicationRule(string name, string appPath, Directions direction, Actions action, int protocol, string description, string remoteAddresses = AnyRemoteAddress)
        {
            activityLogger.LogDebug($"Creating Application Rule: '{name}' for '{appPath}'");
            string grouping = (!string.IsNullOrEmpty(description) && description.StartsWith(MFWConstants.WildcardDescriptionPrefix, StringComparison.OrdinalIgnoreCase))
                ? MFWConstants.WildcardRuleGroup : MFWConstants.MainRuleGroup;
            BuildAndCreateRule(name, description, grouping, direction, action, protocol, appPath, "", RuleType.Program, remoteAddresses);
        }

        private void CreateServiceRule(string name, string serviceName, Directions direction, Actions action, int protocol, string? appPath = null, string remoteAddresses = AnyRemoteAddress)
        {
            activityLogger.LogDebug($"Creating Service Rule: '{name}' for service '{serviceName}' with AppPath: '{appPath ?? "null"}'");
            BuildAndCreateRule(name, "", MFWConstants.MainRuleGroup, direction, action, protocol, appPath!, serviceName, RuleType.Service, remoteAddresses);
        }

        public async Task DeleteGroupAsync(string groupName)
        {
            await Task.Run(() =>
            {
                activityLogger.LogDebug($"Deleting all rules in group: {groupName}");
                var result = _ruleLifecycleBackend.DeleteByGroup(groupName);
                if (!result.Succeeded)
                {
                    LogLifecycleFailure(result, $"DeleteGroupAsync failed for {groupName}.");
                }
            });
        }

        public void DeleteAllMfwRules()
        {
            var saved = _wildcardRuleService.GetRules();
            _wildcardRuleService.ReplaceForImport(saved, []);
            try
            {
                var result = _ruleLifecycleBackend.DeleteAllMfwRules();
                if (!result.Succeeded)
                    throw new InvalidOperationException($"Could not delete all firewall rules: {result.Error}");
            }
            catch
            {
                // Restore the definitions, without overwriting a concurrent edit.
                _wildcardRuleService.ReplaceForImport([], saved);
                throw;
            }

            activityLogger.LogChange("Bulk Delete", "All Minimal Firewall rules deleted by user.");
        }

        public bool UpdateWildcardRule(WildcardRule oldRule, WildcardRule newRule)
        {
            // Keep the old rules when the edit was refused: their definition is still the active one.
            if (!_wildcardRuleService.UpdateRule(oldRule, newRule))
            {
                activityLogger.LogDebug($"[Wildcard] Edit of '{oldRule.FolderPath}' not applied: the definition no longer exists or another wildcard already covers '{newRule.FolderPath}' ({newRule.ExeName}).");
                return false;
            }

            DeleteRulesForWildcard(oldRule);
            activityLogger.LogChange("Wildcard Rule Updated", newRule.FolderPath);
            return true;
        }

        public void RemoveWildcardRule(WildcardRule rule)
        {
            if (!_wildcardRuleService.RemoveRule(rule)) return;
            DeleteRulesForWildcard(rule);
            activityLogger.LogChange("Wildcard Rule Removed", rule.FolderPath);
        }

        public void RemoveWildcardDefinitionOnly(WildcardRule rule)
        {
            _wildcardRuleService.RemoveRule(rule);
            activityLogger.LogChange("Wildcard Definition Removed", rule.FolderPath);
        }

        /// <summary>
        /// Creates the firewall rules a wildcard definition asks for. Throws when any of them could
        /// not be created, so the caller can show the blocked connection instead of hiding it.
        /// </summary>
        public void ApplyWildcardMatch(string appPath, string serviceName, WildcardRule rule, bool servicesConfirmed = false)
        {
            // Never one rule for all of svchost: only a single known service, or the ones the user picked.
            if (SharedServiceHost.IsServiceHost(appPath) &&
                SharedServiceHost.ServicesForAutomaticRule(appPath, serviceName, servicesConfirmed).Count == 0)
            {
                throw new InvalidOperationException($"No single service was chosen for the shared svchost '{appPath}' (services: '{serviceName}').");
            }

            if (!WildcardAction.TryParse(rule.Action, out Actions parsedAction, out Directions parsedDirection))
            {
                throw new ArgumentException($"Invalid action '{rule.Action}' in the wildcard for {rule.FolderPath}.");
            }

            if (!ValidationUtility.ValidatePortString(rule.LocalPorts, out string localPortError))
            {
                throw new ArgumentException($"Invalid local ports '{rule.LocalPorts}' in the wildcard for {rule.FolderPath}: {localPortError}");
            }
            if (!ValidationUtility.ValidatePortString(rule.RemotePorts, out string remotePortError))
            {
                throw new ArgumentException($"Invalid remote ports '{rule.RemotePorts}' in the wildcard for {rule.FolderPath}: {remotePortError}");
            }
            if (!ValidationUtility.ValidateAddressString(rule.RemoteAddresses, out string remoteAddressError))
            {
                throw new ArgumentException($"Invalid remote addresses '{rule.RemoteAddresses}' in the wildcard for {rule.FolderPath}: {remoteAddressError}");
            }

            var errors = new List<string>();

            void createRule(string baseName, Directions dir, Actions act, int protocol, string? serviceNameToUse)
            {
                // MFW prefix to protect wildcard generated rules
                string safeName = baseName.StartsWith("MFW - ", StringComparison.OrdinalIgnoreCase) ? baseName : $"MFW - {baseName}";

                var vm = new AdvancedRuleViewModel
                {
                    Name = safeName,
                    ApplicationName = string.IsNullOrEmpty(serviceNameToUse) ? appPath : "",
                    ServiceName = !string.IsNullOrEmpty(serviceNameToUse) ? serviceNameToUse : "",
                    Direction = dir,
                    Status = act == Actions.Allow ? "Allow" : "Block",
                    IsEnabled = true,
                    Grouping = MFWConstants.WildcardRuleGroup,
                    Description = GetWildcardDescription(rule),
                    Protocol = protocol,
                    LocalPorts = (protocol == 6 || protocol == 17) ? (string.IsNullOrEmpty(rule.LocalPorts) ? "*" : rule.LocalPorts) : "*",
                    RemotePorts = (protocol == 6 || protocol == 17) ? (string.IsNullOrEmpty(rule.RemotePorts) ? "*" : rule.RemotePorts) : "*",
                    LocalAddresses = "*",
                    RemoteAddresses = string.IsNullOrEmpty(rule.RemoteAddresses) ? "*" : rule.RemoteAddresses,
                    Profiles = "All",
                    Type = RuleType.Wildcard,
                    InterfaceTypes = "All",
                    IcmpTypesAndCodes = ""
                };

                try
                {
                    CreateSingleAdvancedRule(vm, "All", "");
                    activityLogger.LogDebug($"[ApplyWildcardMatch] Successfully created rule '{baseName}' from wildcard match.");
                }
                catch (Exception ex)
                {
                    activityLogger.LogException($"ApplyWildcardMatch-CreateRule-{baseName}", ex);
                    errors.Add($"'{baseName}': {ex.Message}");
                }
            }

            var serviceNames = SharedServiceHost.ServicesForAutomaticRule(appPath, serviceName, servicesConfirmed);
            bool isSvcHost = SharedServiceHost.IsServiceHost(appPath);
            string appNameBase = Path.GetFileNameWithoutExtension(appPath);

            List<string?> servicesToCreateRulesFor;
            if (serviceNames.Count > 0)
            {
                servicesToCreateRulesFor = [.. serviceNames];
            }
            else if (isSvcHost)
            {
                // Unreachable: refused above.
                return;
            }
            else
            {
                servicesToCreateRulesFor = [null];
            }

            foreach (var sName in servicesToCreateRulesFor)
            {
                string ruleNameBase = string.IsNullOrEmpty(sName) ?
                appNameBase : (sName == "*" ? appNameBase : sName);

                // Port filters need TCP/UDP rules; without them one Any rule also covers other protocols (upstream).
                if (rule.Protocol == ProtocolTypes.Any.Value && !(IsAnyValue(rule.LocalPorts) && IsAnyValue(rule.RemotePorts)))
                {
                    string actionStr = parsedAction == Actions.Allow ? "" : "Block ";
                    ProcessTcpAndUdpRules(parsedDirection, (dir, proto, suffix) =>
                    {
                        string dirStr = dir == Directions.Incoming ? "In" : "Out";
                        createRule($"{ruleNameBase} - {actionStr}{dirStr}{suffix}", dir, parsedAction, proto, sName);
                    });
                }
                else
                {
                    ApplyRuleAction(ruleNameBase, parsedAction, parsedDirection, (name, dir, act) => createRule(name, dir, act, rule.Protocol, sName));
                }
            }

            if (errors.Count > 0)
            {
                throw new InvalidOperationException(
                    $"The wildcard for {rule.FolderPath} could not be applied to {appPath}. {string.Join(" ", errors)}");
            }

            activityLogger.LogChange("Wildcard Rule Applied", rule.Action + " for " + appPath);
        }

        public async Task<List<string>> CleanUpOrphanedRulesAsync(CancellationToken token, IProgress<int>? progress = null)
        {
            var orphanedRules = new List<FirewallRuleSnapshot>();
            var query = _ruleQueryBackend.GetAllRuleSnapshots();
            if (!query.Succeeded || query.Value is null)
            {
                LogQueryFailure(query, "CleanUpOrphanedRulesAsync failed to enumerate rules.");
                return [];
            }

            // Rules whose properties could not be read are skipped, as before.
            var mfwRulesData = query.Value.Where(rule => MfwRuleGroups.IsMfwGroup(rule.Grouping)).ToList();

            int total = mfwRulesData.Count;
            if (total == 0)
            {
                progress?.Report(100);
                return [];
            }

            int processed = 0;

            // Execute safe, COM-free validation on the background thread
            await Task.Run(() =>
            {
                foreach (var rule in mfwRulesData)
                {
                    if (token.IsCancellationRequested)
                    {
                        break;
                    }

                    string appPath = rule.ApplicationName;

                    // The kernel ("System") is not a file, and Minimal Firewall's own system rules are
                    // managed by Lockdown: neither can be orphaned.
                    if (!string.IsNullOrEmpty(appPath) && appPath != "*" && !appPath.StartsWith('@') &&
                        !PathResolver.IsKernelProgram(appPath) &&
                        !rule.Name.StartsWith(SystemRulePrefix, StringComparison.OrdinalIgnoreCase))
                    {
                        string expandedPath = Environment.ExpandEnvironmentVariables(appPath);
                        if (!File.Exists(expandedPath) && !expandedPath.Contains("WindowsApps", StringComparison.OrdinalIgnoreCase) && !expandedPath.Contains("SystemApps", StringComparison.OrdinalIgnoreCase))
                        {
                            orphanedRules.Add(rule);
                            activityLogger.LogDebug($"Found orphaned rule '{rule.Name}' for path: {expandedPath}");
                        }
                    }

                    processed++;
                    progress?.Report((processed * 100) / total);
                }
            }, token);

            if (token.IsCancellationRequested)
            {
                return [];
            }

            if (orphanedRules.Count != 0)
            {
                activityLogger.LogDebug($"Deleting {orphanedRules.Count} orphaned rules.");
                // Another program may have a working rule with the same name, so never delete by name.
                var deleteResult = _ruleLifecycleBackend.DeleteExactRules(orphanedRules);
                if (!deleteResult.Succeeded)
                {
                    throw new InvalidOperationException(deleteResult.Error ?? "The orphaned rules could not be deleted.", deleteResult.Exception);
                }

                // Read back. Exact deletion renames a rule before removing it, so compare without the name.
                var deleted = orphanedRules.Select(rule => rule with { Name = string.Empty }).ToHashSet();
                if (GetAllRuleSnapshots().Any(rule => deleted.Contains(rule with { Name = string.Empty })))
                {
                    throw new InvalidOperationException("Windows Firewall still returns orphaned rules that were deleted.");
                }

                activityLogger.LogChange("Orphaned Rules Cleaned", $"{orphanedRules.Count} rules deleted.");
            }

            return orphanedRules.ConvertAll(rule => rule.Name);
        }

        /// <summary>
        /// Deletes the extra copies of Minimal Firewall rules that exist more than once with identical
        /// settings, keeping one (upstream #222). Returns how many copies were deleted.
        /// Throws when the rules cannot be read or the result cannot be verified.
        /// </summary>
        public int DeleteExactDuplicateRules()
        {
            var query = _ruleQueryBackend.GetAllRuleSnapshots();
            if (!query.Succeeded || query.Value is null)
            {
                throw new InvalidOperationException(query.Error ?? "The firewall rules could not be read.");
            }

            var extraCopies = DuplicateRuleCleanup.FindExtraCopies(query.Value);
            if (extraCopies.Count == 0)
            {
                return 0;
            }

            // Deletes exactly these copies, even though they share their names with the kept rule.
            var result = _ruleLifecycleBackend.DeleteExactRules(extraCopies);
            if (!result.Succeeded)
            {
                LogLifecycleFailure(result, "DeleteExactDuplicateRules failed.");
                throw new InvalidOperationException(result.Error ?? "The duplicate rules could not be deleted.");
            }

            // Read back: each duplicated rule must now exist exactly once.
            var verify = _ruleQueryBackend.GetAllRuleSnapshots();
            if (!verify.Succeeded || verify.Value is null)
            {
                throw new InvalidOperationException("Duplicate cleanup could not be verified: the firewall rules could not be read.");
            }

            foreach (var kept in extraCopies.DistinctBy(rule => rule.Name, StringComparer.OrdinalIgnoreCase))
            {
                int remaining = verify.Value.Count(rule => DuplicateRuleCleanup.AreDuplicates(rule, kept));
                if (remaining != 1)
                {
                    throw new InvalidOperationException(
                        $"Duplicate cleanup could not be verified: rule '{kept.Name}' should exist once but Windows Firewall returned {remaining}.");
                }
            }

            activityLogger.LogChange("Duplicate Rules Cleaned", $"{extraCopies.Count} exact duplicate rule(s) deleted.");
            return extraCopies.Count;
        }

        public async Task<string> ExportAllMfwRulesAsync()
        {
            var advancedRules = await _dataService.GetRulesForBackupAsync();
            var portableAdvancedRules = advancedRules
                // Never export Block All: importing it would silently cut the network.
                .Where(rule => !VerifiedRuleImport.Protected(rule.Name))
                .Select(CloneAdvancedRuleForExport)
                .ToList();

            var portableWildcardRules = _wildcardRuleService.GetRules()
                .Select(CloneWildcardRuleForExport)
                .ToList();

            var container = new ExportContainer
            {
                ExportDate = DateTime.UtcNow,
                AdvancedRules = portableAdvancedRules,
                WildcardRules = portableWildcardRules
            };

            return JsonSerializer.Serialize(
                container,
                ExportContainerJsonContext.Default.ExportContainer);
        }

        private static AdvancedRuleViewModel CloneAdvancedRuleForExport(AdvancedRuleViewModel rule)
            => new()
            {
                Name = rule.Name,
                Status = rule.Status,
                IsEnabled = rule.IsEnabled,
                Direction = rule.Direction,
                LocalPorts = rule.LocalPorts,
                RemotePorts = rule.RemotePorts,
                Protocol = rule.Protocol,
                ProtocolName = rule.ProtocolName,
                ApplicationName = PathResolver.ConvertToEnvironmentPath(rule.ApplicationName),
                ServiceName = rule.ServiceName,
                LocalAddresses = rule.LocalAddresses,
                RemoteAddresses = rule.RemoteAddresses,
                Profiles = rule.Profiles,
                Description = rule.Description,
                Grouping = rule.Grouping,
                Type = rule.Type,
                LocalAppPackageId = rule.LocalAppPackageId,
                LocalUser = rule.LocalUser,
                WildcardDefinition = rule.WildcardDefinition is null
                    ? null
                    : CloneWildcardRuleForExport(rule.WildcardDefinition),
                InterfaceTypes = rule.InterfaceTypes,
                IcmpTypesAndCodes = rule.IcmpTypesAndCodes,
                DateAdded = rule.DateAdded,
                AutoAllowedPublisher = rule.AutoAllowedPublisher
            };

        private static WildcardRule CloneWildcardRuleForExport(WildcardRule rule)
            => new()
            {
                FolderPath = PathResolver.ConvertToEnvironmentPath(rule.FolderPath),
                ExeName = rule.ExeName,
                Action = rule.Action,
                Protocol = rule.Protocol,
                LocalPorts = rule.LocalPorts,
                RemotePorts = rule.RemotePorts,
                RemoteAddresses = rule.RemoteAddresses
            };

        public async Task ImportRulesAsync(string jsonContent, bool replace)
        {
            var queue = BackgroundTaskService ?? throw new InvalidOperationException("Firewall task queue is unavailable.");
            var job = new ImportRulesPayload { JsonContent = jsonContent, Replace = replace };
            queue.EnqueueTask(new FirewallTask(FirewallTaskType.ImportRules, job, "Importing firewall rules"));
            await queue.WhenIdleAsync();
            if (!job.Completed || job.Failure is not null)
            {
                throw new InvalidOperationException(job.Failure ?? "Import did not complete. Refresh the rule list before retrying.");
            }
        }

        // Legacy asynchronous enqueue API: acceptance means queued, not successfully applied.
        public bool EnqueueImportTasks(string jsonContent, bool replace, out int advancedCount, out int wildcardCount)
        {
            advancedCount = wildcardCount = 0;
            if (BackgroundTaskService is null ||
                !FirewallConfigTransferCoordinator.TryDeserializeAndValidate(jsonContent, out var parsed, out _))
            {
                return false;
            }
            var job = new ImportRulesPayload { JsonContent = jsonContent, Replace = replace };
            BackgroundTaskService.EnqueueTask(new FirewallTask(FirewallTaskType.ImportRules, job, "Importing firewall rules"));
            advancedCount = parsed!.AdvancedRules.Count;
            wildcardCount = parsed.WildcardRules.Count;
            return true;
        }

        // Run the whole operation inside ONE queue entry. Never enqueue dependent edits or wait for the worker here.
        internal void ApplyImport(ImportRulesPayload job)
        {
            try
            {
                if (!FirewallConfigTransferCoordinator.TryDeserializeAndValidate(job.JsonContent, out var parsed, out string reason))
                    throw new InvalidDataException(reason);
                new VerifiedRuleImport(_ruleQueryBackend, _ruleLifecycleBackend, _ruleCreationBackend, _wildcardRuleService)
                    .Apply(parsed!, job.Replace);
                activityLogger.LogChange("Rules Imported", $"Verified {parsed!.AdvancedRules.Count} advanced and {parsed.WildcardRules.Count} wildcard entries." +
                    (parsed.SkippedPackageRules > 0 ? $" Skipped {parsed.SkippedPackageRules} Microsoft Store rule(s)." : string.Empty));
            }
            catch (Exception ex)
            {
                job.Failure = ex.Message;
                throw;
            }
            finally { job.Completed = true; }
        }
    }
}
