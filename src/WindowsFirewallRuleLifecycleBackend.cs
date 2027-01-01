using NetFwTypeLib;
using MinimalFirewall.TypedObjects;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace MinimalFirewall;

public sealed class WindowsFirewallRuleLifecycleBackend : IFirewallRuleLifecycleBackend
{
    private const int E_ACCESSDENIED = unchecked((int)0x80070005);
    private const int HRESULT_FROM_WIN32_ERROR_FILE_NOT_FOUND = unchecked((int)0x80070002);
    private static readonly Lazy<Type?> _firewallPolicyType = new(() => Type.GetTypeFromProgID("HNetCfg.FwPolicy2"));

private static INetFwPolicy2 GetLocalPolicy()
        {
            if (_firewallPolicyType.Value == null)
            {
                throw new InvalidOperationException("Firewall policy type could not be retrieved.");
            }
            return (INetFwPolicy2)Activator.CreateInstance(_firewallPolicyType.Value)!;
        }

/// <summary>
/// Deletes the rules that match, and only those. Windows removes rules by name and names are not
/// unique, so collecting names first could delete an unrelated rule that shares one.
/// </summary>
private static int DeleteMatchingRules(Func<INetFwRule2, bool> predicate)
        {
            var targets = new List<DeletionTarget>();
            INetFwPolicy2 firewallPolicy = GetLocalPolicy();
            INetFwRules? comRules = null;
            try
            {
                comRules = firewallPolicy.Rules;
                foreach (INetFwRule2 rule in comRules)
                {
                    bool keep = false;
                    try
                    {
                        if (Matches(rule, predicate))
                        {
                            targets.Add(DeletionTarget.For(rule, WindowsFirewallRuleQueryBackend.CreateSnapshot(rule)));
                            keep = true;
                        }
                    }
                    finally
                    {
                        if (!keep)
                        {
                            Marshal.ReleaseComObject(rule);
                        }
                    }
                }

                RemoveTargets(comRules, targets);
                return targets.Count;
            }
            finally
            {
                ReleaseAll(targets, comRules, firewallPolicy);
            }
        }

private static bool Matches(INetFwRule2 rule, Func<INetFwRule2, bool> predicate)
        {
            try
            {
                return predicate(rule);
            }
            catch (Exception ex)
            {
                AppLog.Report($"[WARN] Error checking rule predicate: {ex.Message}");
                return false;
            }
        }

private static void DeleteRulesByPath(IReadOnlyList<string> appPaths)
        {
            if (appPaths.Count == 0)
            {
                return;
            }

            var pathSet = new HashSet<string>(appPaths.Select(PathResolver.NormalizePath), StringComparer.OrdinalIgnoreCase);

            DeleteMatchingRules(rule =>
                !string.IsNullOrEmpty(rule.ApplicationName) &&
                pathSet.Contains(PathResolver.NormalizePath(rule.ApplicationName))
            );
        }

private static void DeleteUwpRules(IReadOnlyList<string> packageFamilyNames)
        {
            if (packageFamilyNames.Count == 0)
            {
                return;
            }

            var pfnSet = new HashSet<string>(packageFamilyNames, StringComparer.OrdinalIgnoreCase);

            DeleteMatchingRules(rule =>
                rule.Description is { } description &&
                description.StartsWith(MFWConstants.UwpDescriptionPrefix, StringComparison.Ordinal) &&
                pfnSet.Contains(description[MFWConstants.UwpDescriptionPrefix.Length..]));
        }

/// <summary>Deletes every rule it can. Returns the errors; a rule that no longer exists is not one.</summary>
private static List<string> DeleteRulesByName(List<string> ruleNames)
        {
            var errors = new List<string>();
            if (ruleNames.Count == 0)
            {
                return errors;
            }

            INetFwPolicy2 firewallPolicy = GetLocalPolicy();
            if (firewallPolicy?.Rules == null)
            {
                errors.Add("The firewall policy could not be opened.");
                return errors;
            }

            var rulesCollection = firewallPolicy.Rules;
            try
            {
                foreach (var name in ruleNames)
                {
                    try
                    {
                        rulesCollection.Remove(name);
                    }
                    catch (FileNotFoundException)
                    {
                        AppLog.Report($"[WARN] DeleteRulesByName: Rule '{name}' not found for removal.");
                    }
                    catch (COMException ex)
                    {
                        AppLog.Report($"[ERROR] DeleteRulesByName ('{name}'): {FirewallRuleUpdateErrorMapper.DescribeHResult(ex.HResult)} Details: {ex.Message}");
                        if (ex.HResult == E_ACCESSDENIED)
                        {
                            AppLog.Report($"[ERROR] DeleteRulesByName ('{name}'): Access Denied.");
                        }
                        else if (ex.HResult == HRESULT_FROM_WIN32_ERROR_FILE_NOT_FOUND)
                        {
                            AppLog.Report($"[WARN] DeleteRulesByName: Rule '{name}' not found (reported via COMException HResult).");
                            continue;
                        }
                        errors.Add($"'{name}': {ex.Message}");
                    }
                    catch (Exception ex)
                    {
                        AppLog.Report($"[ERROR] DeleteRulesByName ('{name}'): Unexpected error during removal. Type: {ex.GetType().Name}. Message: {ex.Message}");
                        errors.Add($"'{name}': {ex.Message}");
                    }
                }

                return errors;
            }
            finally
            {
                if (rulesCollection != null)
                {
                    Marshal.ReleaseComObject(rulesCollection);
                }

                if (firewallPolicy != null)
                {
                    Marshal.ReleaseComObject(firewallPolicy);
                }
            }
        }

private static void DeleteRulesByDescription(string description)
        {
            if (string.IsNullOrEmpty(description))
            {
                return;
            }

            DeleteMatchingRules(rule => string.Equals(rule.Description, description, StringComparison.OrdinalIgnoreCase));
        }

private static void DeleteRulesByGroup(string groupName)
        {
            if (string.IsNullOrEmpty(groupName))
            {
                return;
            }

            DeleteMatchingRules(rule => string.Equals(rule.Grouping, groupName, StringComparison.OrdinalIgnoreCase));
        }

private static void DeleteAllMfwRulesCore()
        {
            int deleted = DeleteMatchingRules(rule =>
                !string.IsNullOrEmpty(rule.Grouping) &&
                (rule.Grouping.EndsWith(MFWConstants.MfwRuleSuffix) ||
                 rule.Grouping == MFWConstants.MainRuleGroup ||
                 rule.Grouping == MFWConstants.WildcardRuleGroup)
            );

            AppLog.Report($"[INFO] DeleteAllMfwRules: Deleted {deleted} MFW rules.");
        }

private static void SetRuleEnabledState(string ruleName, bool isEnabled, string callerName)
        {
            if (string.IsNullOrEmpty(ruleName))
            {
                return;
            }

            INetFwPolicy2 firewallPolicy = GetLocalPolicy();
            if (firewallPolicy == null)
            {
                return;
            }

            INetFwRules? rulesCollection = null;
            try
            {
                rulesCollection = firewallPolicy.Rules;
                if (rulesCollection == null)
                {
                    return;
                }

                if (rulesCollection.Item(ruleName) is INetFwRule2 rule)
                {
                    try
                    {
                        if (isEnabled)
                        {
                            bool canEnable;
                            try { canEnable = WindowsFirewallRuleQueryBackend.CanEnableRule(rule); }
                            catch (COMException ex)
                            {
                                throw new InvalidOperationException("Could not verify the package scope of the rule.", ex);
                            }

                            if (!canEnable)
                                throw new InvalidOperationException(FirewallRuleCreationMapper.PackageScopeUnavailable);
                        }

                        rule.Enabled = isEnabled;
                    }
                    finally
                    {
                        Marshal.ReleaseComObject(rule);
                    }
                }
            }
            catch (FileNotFoundException)
            {
                AppLog.Report($"[WARN] {callerName}: Rule '{ruleName}' not found.");
            }
            catch (COMException ex)
            {
                AppLog.Report($"[ERROR] {callerName} ('{ruleName}'): {FirewallRuleUpdateErrorMapper.DescribeHResult(ex.HResult)} Details: {ex.Message}");
            }
            finally
            {
                if (rulesCollection != null)
                {
                    Marshal.ReleaseComObject(rulesCollection);
                }

                if (firewallPolicy != null)
                {
                    Marshal.ReleaseComObject(firewallPolicy);
                }
            }
        }

    public FirewallRuleLifecycleOperationResult DeleteConflictingServiceRules(string serviceName, Actions newAction, Directions newDirection)
        => Execute(() => DeleteConflictingServiceRulesCore(serviceName, newAction, newDirection), "delete conflicting service rules");

    private static void DeleteConflictingServiceRulesCore(string serviceName, Actions newAction, Directions newDirection)
    {
        if (string.IsNullOrEmpty(serviceName))
        {
            return;
        }

        var conflictingAction = newAction == Actions.Allow
            ? NET_FW_ACTION_.NET_FW_ACTION_BLOCK
            : NET_FW_ACTION_.NET_FW_ACTION_ALLOW;
        var conflictingDirection = (NET_FW_RULE_DIRECTION_)newDirection;

        DeleteMatchingRules(rule =>
            string.Equals(rule.serviceName, serviceName, StringComparison.OrdinalIgnoreCase) &&
            (rule.Direction == conflictingDirection || rule.Direction == NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_MAX) &&
            rule.Action == conflictingAction);
    }

    public FirewallRuleLifecycleOperationResult DeleteByPath(IReadOnlyList<string> appPaths)
        => Execute(() => DeleteRulesByPath(appPaths), "delete rules by path");

    public FirewallRuleLifecycleOperationResult DeleteUwp(IReadOnlyList<string> packageFamilyNames)
        => Execute(() => DeleteUwpRules(packageFamilyNames), "delete UWP rules");

    public FirewallRuleLifecycleOperationResult DeleteByName(IReadOnlyList<string> ruleNames)
        => Execute(() =>
        {
            // Callers forget a rule once it is reported deleted, so a refused deletion must be visible.
            var errors = DeleteRulesByName([.. ruleNames]);
            if (errors.Count > 0)
            {
                throw new InvalidOperationException(string.Join(" ", errors));
            }
        }, "delete rules by name");

    public FirewallRuleLifecycleOperationResult DeleteExactRules(IReadOnlyList<FirewallRuleSnapshot> snapshots)
        => Execute(() => DeleteExactRulesCore(snapshots), "delete exact rules");

    public FirewallRuleLifecycleOperationResult DeleteByDescription(string description)
        => Execute(() => DeleteRulesByDescription(description), "delete rules by description");

    public FirewallRuleLifecycleOperationResult DeleteByGroup(string groupName)
        => Execute(() => DeleteRulesByGroup(groupName), "delete rules by group");

    public FirewallRuleLifecycleOperationResult DeleteAllMfwRules()
        => Execute(DeleteAllMfwRulesCore, "delete all Minimal Firewall rules");

    public FirewallRuleLifecycleOperationResult EnableByName(string ruleName)
        => Execute(() => SetRuleEnabledState(ruleName, true, nameof(EnableByName)), "enable rule");

    public FirewallRuleLifecycleOperationResult DisableByName(string ruleName)
        => Execute(() => SetRuleEnabledState(ruleName, false, nameof(DisableByName)), "disable rule");

    private static FirewallRuleLifecycleOperationResult Execute(
        Action operation,
        string operationName)
    {
        try
        {
            operation();
            return FirewallRuleLifecycleOperationResult.Success();
        }
        catch (COMException ex)
        {
            return FirewallRuleLifecycleOperationResult.Failure(
                $"{operationName} failed. {FirewallRuleUpdateErrorMapper.DescribeHResult(ex.HResult)} Details: {ex.Message}", ex);
        }
        catch (UnauthorizedAccessException ex)
        {
            return FirewallRuleLifecycleOperationResult.Failure(
                $"{operationName} failed. {FirewallRuleUpdateErrorMapper.DescribeHResult(ex.HResult)} Details: {ex.Message}", ex);
        }
        catch (InvalidOperationException ex)
        {
            return FirewallRuleLifecycleOperationResult.Failure(
                $"{operationName} failed: {ex.Message}", ex);
        }
    }

    /// <summary>
    /// Windows can only remove a rule by name, and names are not unique. Each target is therefore
    /// renamed to a unique transaction name first, then removed under that name, so no other rule
    /// that shares its original name is touched.
    /// </summary>
    private static void DeleteExactRulesCore(IReadOnlyList<FirewallRuleSnapshot> snapshots)
    {
        if (snapshots.Count == 0)
        {
            return;
        }

        var remaining = new List<FirewallRuleSnapshot>(snapshots);
        var targets = new List<DeletionTarget>();
        INetFwPolicy2 firewallPolicy = GetLocalPolicy();
        INetFwRules? comRules = null;

        try
        {
            comRules = firewallPolicy.Rules;
            foreach (INetFwRule2 rule in comRules)
            {
                bool keep = false;
                try
                {
                    var live = WindowsFirewallRuleQueryBackend.CreateSnapshot(rule);
                    int index = remaining.IndexOf(live);
                    if (index >= 0)
                    {
                        remaining.RemoveAt(index);
                        targets.Add(DeletionTarget.For(rule, live));
                        keep = true;
                    }
                }
                finally
                {
                    if (!keep)
                    {
                        Marshal.ReleaseComObject(rule);
                    }
                }
            }

            if (remaining.Count > 0)
            {
                throw new InvalidOperationException(
                    "The target firewall rules changed before deletion began. Nothing was deleted. " +
                    "Refresh the rule list and try again.");
            }

            RemoveTargets(comRules, targets);
        }
        finally
        {
            ReleaseAll(targets, comRules, firewallPolicy);
        }
    }

    /// <summary>A live rule to delete, with the unique name it is removed under.</summary>
    private sealed record DeletionTarget(INetFwRule2 Rule, string OriginalName, string TransactionName, bool IsTemporaryGrant)
    {
        internal static DeletionTarget For(INetFwRule2 rule, FirewallRuleSnapshot live)
        {
            var transaction = TemporaryGrantExpiryDefinition.DeletionTransactionIdentity(live, Guid.NewGuid());
            return new(rule, live.Name, transaction.Name, transaction.IsTemporaryGrant);
        }
    }

    private static void RemoveTargets(INetFwRules comRules, IReadOnlyList<DeletionTarget> targets)
    {
        var renamed = new List<DeletionTarget>();
        try
        {
            foreach (var target in targets)
            {
                target.Rule.Name = target.TransactionName;
                renamed.Add(target);
            }
        }
        catch
        {
            foreach (var target in renamed)
            {
                if (target.IsTemporaryGrant) continue; // Keep the scheduled cleanup identity; never revive a removed allowance.
                try { target.Rule.Name = target.OriginalName; }
                catch (COMException ex) { AppLog.Report($"[ERROR] DeleteExactRules: could not restore name '{target.OriginalName}': {ex.Message}"); }
            }

            throw;
        }

        var removed = new List<INetFwRule2>();
        try
        {
            foreach (var target in targets)
            {
                comRules.Remove(target.TransactionName);
                removed.Add(target.Rule);
            }
        }
        catch (Exception removalError)
        {
            // Restore the original native objects, not reconstructed projections that could
            // drop Windows-only constraints. Still fail the transaction if restoration succeeded.
            var failures = new List<string>();
            foreach (var target in targets)
            {
                // The scheduled cleanup may already have removed this allowance.
                // Do not re-add it or mutate a now-expired rule during rollback.
                if (target.IsTemporaryGrant) continue;
                try
                {
                    target.Rule.Name = target.OriginalName;
                    if (removed.Contains(target.Rule)) comRules.Add(target.Rule);
                }
                catch (Exception restoreError) { failures.Add(restoreError.Message); }
            }
            if (failures.Count != 0)
                throw new InvalidOperationException("Exact removal failed; rollback incomplete: " + string.Join("; ", failures), removalError);
            throw;
        }
    }

    private static void ReleaseAll(List<DeletionTarget> targets, INetFwRules? comRules, INetFwPolicy2 firewallPolicy)
    {
        foreach (var target in targets)
        {
            Marshal.ReleaseComObject(target.Rule);
        }

        if (comRules != null)
        {
            Marshal.ReleaseComObject(comRules);
        }

        Marshal.ReleaseComObject(firewallPolicy);
    }
}
