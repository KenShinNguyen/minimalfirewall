namespace MinimalFirewall;

public sealed class FirewallPolicyOperationResult
{
    public FirewallOutboundAction RequestedAction { get; init; }

    public bool Succeeded { get; init; }

    public bool RolledBack { get; init; }

    public bool RollbackIncomplete { get; init; }

    /// <summary>Only true after a failed transition was re-read as Allow on all three profiles.</summary>
    public bool VerifiedAllowAfterFailure { get; init; }

    public string? DiagnosticSummary { get; init; }
}
