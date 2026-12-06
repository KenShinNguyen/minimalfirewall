using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using NetFwTypeLib;

namespace MinimalFirewall;

public sealed class WindowsSystemFirewallRuleBackend : ISystemFirewallRuleBackend
{
    private readonly IFirewallRuleLifecycleBackend _lifecycleBackend;
    private readonly IFirewallRuleCreationBackend _creationBackend;

    public WindowsSystemFirewallRuleBackend(
        IFirewallRuleLifecycleBackend? lifecycleBackend = null,
        IFirewallRuleCreationBackend? creationBackend = null)
    {
        _lifecycleBackend = lifecycleBackend ?? new WindowsFirewallRuleLifecycleBackend();
        _creationBackend = creationBackend ?? new WindowsFirewallRuleCreationBackend();
    }

    public SystemFirewallRuleOperationResult EnsureRule(SystemFirewallRuleDefinition definition)
    {
        try
        {
            switch (InspectRule(definition, enableIfDisabled: true))
            {
                case SystemFirewallRuleState.Active:
                    return SystemFirewallRuleOperationResult.Success();

                case SystemFirewallRuleState.Mismatched:
                    // A stale copy with a different direction, action, protocol or target
                    // must not stand in for the requested rule: replace it.
                    var deleteResult = _lifecycleBackend.DeleteByName([definition.Name]);
                    if (!deleteResult.Succeeded)
                    {
                        return SystemFirewallRuleOperationResult.Failure(
                            deleteResult.Error ?? "Failed to replace a mismatched firewall rule.");
                    }

                    break;
            }

            var creationResult = _creationBackend.CreateRule(
                new FirewallRuleCreationDefinition(
                    definition.Name,
                    definition.Description,
                    definition.Enabled,
                    MFWConstants.MainRuleGroup,
                    (int)definition.Protocol,
                    definition.Action == SystemFirewallRuleAction.Allow
                        ? FirewallRuleCreationAction.Allow
                        : FirewallRuleCreationAction.Block,
                    definition.Direction == SystemFirewallRuleDirection.Outbound
                        ? FirewallRuleCreationDirection.Outgoing
                        : FirewallRuleCreationDirection.Incoming,
                    definition.ServiceName,
                    definition.ApplicationName,
                    definition.LocalPorts,
                    definition.RemotePorts,
                    string.Empty,
                    string.Empty,
                    string.Empty,
                    FirewallRuleCreationProfile.All,
                    "All"));

            return creationResult.Succeeded
                ? SystemFirewallRuleOperationResult.Success()
                : SystemFirewallRuleOperationResult.Failure(
                    creationResult.Error ?? "Failed to create firewall rule.");
        }
        catch (COMException ex)
        {
            return SystemFirewallRuleOperationResult.Failure(
                $"{FirewallRuleUpdateErrorMapper.DescribeHResult(ex.HResult)} Details: {ex.Message}");
        }
        catch (InvalidOperationException ex)
        {
            return SystemFirewallRuleOperationResult.Failure(
                $"{FirewallRuleUpdateErrorMapper.DescribeHResult(ex.HResult)} Details: {ex.Message}");
        }
    }

    public SystemFirewallRuleOperationResult RemoveRule(string ruleName)
    {
        try
        {
            if (!RuleExists(ruleName))
            {
                return SystemFirewallRuleOperationResult.Success();
            }

            var result = _lifecycleBackend.DeleteByName([ruleName]);
            return result.Succeeded
                ? SystemFirewallRuleOperationResult.Success()
                : SystemFirewallRuleOperationResult.Failure(result.Error ?? "Failed to delete firewall rule.");
        }
        catch (COMException ex)
        {
            return SystemFirewallRuleOperationResult.Failure(
                $"{FirewallRuleUpdateErrorMapper.DescribeHResult(ex.HResult)} Details: {ex.Message}");
        }
    }

    public SystemFirewallRuleState GetRuleState(SystemFirewallRuleDefinition definition)
    {
        try
        {
            return InspectRule(definition, enableIfDisabled: false);
        }
        catch (COMException ex)
        {
            Debug.WriteLine($"[ERROR] GetRuleState ('{definition.Name}'): {FirewallRuleUpdateErrorMapper.DescribeHResult(ex.HResult)} Details: {ex.Message}");
            return SystemFirewallRuleState.Unknown;
        }
    }

    private static bool RuleExists(string ruleName)
    {
        INetFwRule2? rule = GetRuleByName(ruleName);
        if (rule == null)
        {
            return false;
        }

        Marshal.ReleaseComObject(rule);
        return true;
    }

    private static SystemFirewallRuleState InspectRule(
        SystemFirewallRuleDefinition definition,
        bool enableIfDisabled)
    {
        INetFwRule2? rule = GetRuleByName(definition.Name);
        if (rule == null)
        {
            return SystemFirewallRuleState.Missing;
        }

        try
        {
            if (!SystemFirewallRuleMapper.HasSameShape(
                    definition,
                    rule.Direction,
                    rule.Action,
                    rule.Protocol,
                    rule.ApplicationName,
                    rule.serviceName))
            {
                return SystemFirewallRuleState.Mismatched;
            }

            if (!rule.Enabled)
            {
                if (!enableIfDisabled)
                {
                    return SystemFirewallRuleState.Mismatched;
                }

                rule.Enabled = true;
            }

            return SystemFirewallRuleState.Active;
        }
        finally
        {
            Marshal.ReleaseComObject(rule);
        }
    }

    private static INetFwRule2? GetRuleByName(string ruleName)
    {
        if (string.IsNullOrWhiteSpace(ruleName))
        {
            return null;
        }

        INetFwPolicy2? firewallPolicy = null;
        INetFwRules? rulesCollection = null;

        try
        {
            var policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
            if (policyType == null)
            {
                return null;
            }

            firewallPolicy = (INetFwPolicy2?)Activator.CreateInstance(policyType);
            if (firewallPolicy == null)
            {
                return null;
            }

            rulesCollection = firewallPolicy.Rules;
            if (rulesCollection == null)
            {
                return null;
            }

            try
            {
                return rulesCollection.Item(ruleName) as INetFwRule2;
            }
            catch (FileNotFoundException)
            {
                return null;
            }
            catch (COMException ex)
            {
                Debug.WriteLine($"[ERROR] GetRuleByName ('{ruleName}'): {FirewallRuleUpdateErrorMapper.DescribeHResult(ex.HResult)} Details: {ex.Message}");
                return null;
            }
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
}

internal static class SystemFirewallRuleMapper
{
    public static NET_FW_RULE_DIRECTION_ ToComDirection(SystemFirewallRuleDirection direction)
        => direction switch
        {
            SystemFirewallRuleDirection.Outbound =>
                NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_OUT,
            SystemFirewallRuleDirection.Inbound =>
                NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_IN,
            _ => throw new ArgumentOutOfRangeException(nameof(direction), direction, "Unsupported system rule direction.")
        };

    public static NET_FW_ACTION_ ToComAction(SystemFirewallRuleAction action)
        => action switch
        {
            SystemFirewallRuleAction.Allow =>
                NET_FW_ACTION_.NET_FW_ACTION_ALLOW,
            SystemFirewallRuleAction.Block =>
                NET_FW_ACTION_.NET_FW_ACTION_BLOCK,
            _ => throw new ArgumentOutOfRangeException(nameof(action), action, "Unsupported system rule action.")
        };

    public static int ToComProtocol(SystemFirewallRuleProtocol protocol)
        => protocol switch
        {
            SystemFirewallRuleProtocol.Any => 256,
            SystemFirewallRuleProtocol.Tcp => 6,
            SystemFirewallRuleProtocol.Udp => 17,
            _ => throw new ArgumentOutOfRangeException(nameof(protocol), protocol, "Unsupported system rule protocol.")
        };

    /// <summary>
    /// Whether a live rule has the definition's direction, action and protocol, and the same
    /// "has an application / has a service" target. Paths are not compared because Windows may
    /// store a normalized form of the application name.
    /// </summary>
    public static bool HasSameShape(
        SystemFirewallRuleDefinition definition,
        NET_FW_RULE_DIRECTION_ direction,
        NET_FW_ACTION_ action,
        int protocol,
        string? applicationName,
        string? serviceName)
        => direction == ToComDirection(definition.Direction) &&
           action == ToComAction(definition.Action) &&
           protocol == ToComProtocol(definition.Protocol) &&
           string.IsNullOrWhiteSpace(applicationName) == string.IsNullOrWhiteSpace(definition.ApplicationName) &&
           string.IsNullOrWhiteSpace(serviceName) == string.IsNullOrWhiteSpace(definition.ServiceName);

    public static bool ToComEnabled(bool enabled)
        => enabled switch
        {
            true => true,
            false => false
        };
}
