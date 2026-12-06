using System;
using MinimalFirewall.TypedObjects;
using System.Collections.Generic;

namespace MinimalFirewall;

public sealed class FirewallRuleLifecycleOperationResult
{
    public bool Succeeded { get; init; }
    public string? Error { get; init; }
    public int? HResult { get; init; }
    public Exception? Exception { get; init; }

    public static FirewallRuleLifecycleOperationResult Success() =>
        new() { Succeeded = true };

    public static FirewallRuleLifecycleOperationResult Failure(string error, Exception? exception = null) =>
        new()
        {
            Succeeded = false,
            Error = error,
            HResult = exception?.HResult,
            Exception = exception
        };
}

public interface IFirewallRuleLifecycleBackend
{
    FirewallRuleLifecycleOperationResult DeleteByPath(IReadOnlyList<string> appPaths);
    FirewallRuleLifecycleOperationResult DeleteUwp(IReadOnlyList<string> packageFamilyNames);
    FirewallRuleLifecycleOperationResult DeleteByName(IReadOnlyList<string> ruleNames);
    FirewallRuleLifecycleOperationResult DeleteByDescription(string description);
    FirewallRuleLifecycleOperationResult DeleteByGroup(string groupName);
    FirewallRuleLifecycleOperationResult DeleteAllMfwRules();
    FirewallRuleLifecycleOperationResult EnableByName(string ruleName);
    FirewallRuleLifecycleOperationResult DisableByName(string ruleName);
    FirewallRuleLifecycleOperationResult DeleteConflictingServiceRules(string serviceName, Actions newAction, Directions newDirection);

    /// <summary>
    /// Deletes exactly the live rules whose snapshots equal the given snapshots, one live rule per
    /// requested snapshot, even when other rules share their names. If the live rules no longer
    /// match the request, nothing is deleted and the result is a failure.
    /// </summary>
    FirewallRuleLifecycleOperationResult DeleteExactRules(IReadOnlyList<FirewallRuleSnapshot> snapshots) =>
        FirewallRuleLifecycleOperationResult.Failure("Exact rule deletion is not supported by this backend.");
}
