using System;
using MinimalFirewall.TypedObjects;
using System.Collections.Generic;

namespace MinimalFirewall;

/// <summary>A single rule that could not be read or changed while a batch operation kept going.</summary>
public sealed record FirewallRuleOperationFailure(string RuleName, Exception Exception);

public sealed class FirewallRuleQueryResult<T>
{
    public bool Succeeded { get; init; }
    public T? Value { get; init; }
    public string? Error { get; init; }
    public int? HResult { get; init; }
    public Exception? Exception { get; init; }
    public IReadOnlyList<FirewallRuleOperationFailure> RuleFailures { get; init; } = [];

    public static FirewallRuleQueryResult<T> Success(
        T value,
        IReadOnlyList<FirewallRuleOperationFailure>? ruleFailures = null) =>
        new()
        {
            Succeeded = true,
            Value = value,
            RuleFailures = ruleFailures ?? []
        };

    public static FirewallRuleQueryResult<T> Failure(string error, Exception? exception = null) =>
        new()
        {
            Succeeded = false,
            Error = error,
            HResult = exception?.HResult,
            Exception = exception
        };
}

public interface IFirewallRuleQueryBackend
{
    /// <summary>
    /// Returns a COM-free snapshot of every Windows Firewall rule. The backend owns all COM
    /// acquisition and release; callers receive only plain data.
    /// </summary>
    FirewallRuleQueryResult<IReadOnlyList<FirewallRuleSnapshot>> GetAllRuleSnapshots();

    /// <summary>
    /// Enables every disabled Minimal Firewall rule (see <see cref="MfwRuleGroups.IsReenableTargetGroup"/>).
    /// A rule that fails is reported in <c>RuleFailures</c> and the remaining rules are still processed.
    /// </summary>
    FirewallRuleQueryResult<int> EnableMfwRules();

    /// <summary>
    /// Sets the enabled state of every rule in the named group.
    /// A rule that fails is reported in <c>RuleFailures</c> and the remaining rules are still processed.
    /// </summary>
    FirewallRuleQueryResult<int> SetGroupEnabled(string groupName, bool isEnabled);

    /// <summary>
    /// Bitmask of the currently active firewall profiles (Domain = 1, Private = 2, Public = 4).
    /// Returns 0 when the profiles are unknown; callers must then treat profile-specific
    /// rules as unproven.
    /// </summary>
    int GetActiveProfileTypes() => 0;
}

public static class MfwRuleGroups
{
    /// <summary>Whether a rule grouping identifies a Minimal Firewall rule.</summary>
    public static bool IsMfwGroup(string? grouping)
    {
        if (string.IsNullOrEmpty(grouping))
        {
            return false;
        }

        return grouping.EndsWith(MFWConstants.MfwRuleSuffix, StringComparison.OrdinalIgnoreCase) ||
               string.Equals(grouping, MFWConstants.MainRuleGroup, StringComparison.OrdinalIgnoreCase) ||
               string.Equals(grouping, MFWConstants.WildcardRuleGroup, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Grouping test used when re-enabling rules after lockdown. It also accepts the two legacy
    /// group names without the " - MFW" suffix, exactly as the original ReenableMfwRules did.
    /// </summary>
    public static bool IsReenableTargetGroup(string? grouping)
    {
        if (string.IsNullOrEmpty(grouping))
        {
            return false;
        }

        return grouping.EndsWith(MFWConstants.MfwRuleSuffix, StringComparison.OrdinalIgnoreCase) ||
               string.Equals(grouping, "Minimal Firewall", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(grouping, "Minimal Firewall (Wildcard)", StringComparison.OrdinalIgnoreCase);
    }
}
