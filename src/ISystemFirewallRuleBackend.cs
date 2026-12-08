namespace MinimalFirewall;

public enum SystemFirewallRuleDirection
{
    Outbound,
    Inbound
}

public enum SystemFirewallRuleAction
{
    Allow,
    Block
}

/// <summary>What the firewall currently holds under a system rule's name.</summary>
public enum SystemFirewallRuleState
{
    /// <summary>The rule could not be read.</summary>
    Unknown = 0,

    /// <summary>No rule has this name.</summary>
    Missing,

    /// <summary>The rule is enabled and has the definition's direction, action, protocol and target.</summary>
    Active,

    /// <summary>A rule with this name exists but is disabled or differs from the definition.</summary>
    Mismatched
}

public enum SystemFirewallRuleProtocol
{
    Any = 256,
    Tcp = 6,
    Udp = 17
}

public sealed record SystemFirewallRuleDefinition(
    string Name,
    string Description,
    string ApplicationName,
    string ServiceName,
    SystemFirewallRuleDirection Direction,
    SystemFirewallRuleAction Action,
    SystemFirewallRuleProtocol Protocol,
    string RemotePorts,
    string LocalPorts,
    bool Enabled,
    string RemoteAddresses = "*");

public sealed class SystemFirewallRuleOperationResult
{
    public bool Succeeded { get; init; }
    public string? Error { get; init; }

    public static SystemFirewallRuleOperationResult Success() => new() { Succeeded = true };

    public static SystemFirewallRuleOperationResult Failure(string error) =>
        new() { Succeeded = false, Error = error };
}

public interface ISystemFirewallRuleBackend
{
    SystemFirewallRuleOperationResult EnsureRule(SystemFirewallRuleDefinition definition);
    SystemFirewallRuleOperationResult RemoveRule(string ruleName);

    /// <summary>
    /// Reads the live state of the rule named by <paramref name="definition"/> and compares it
    /// with the definition. Backends that cannot read rules report <see cref="SystemFirewallRuleState.Unknown"/>.
    /// </summary>
    SystemFirewallRuleState GetRuleState(SystemFirewallRuleDefinition definition)
        => SystemFirewallRuleState.Unknown;
}
