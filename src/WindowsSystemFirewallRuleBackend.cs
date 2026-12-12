using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using NetFwTypeLib;

namespace MinimalFirewall;

public sealed class WindowsSystemFirewallRuleBackend : ISystemFirewallRuleBackend
{
    private readonly IFirewallRuleLifecycleBackend _lifecycleBackend;
    private readonly IFirewallRuleCreationBackend _creationBackend;
    private readonly Func<string, object?> _readItem;

    public WindowsSystemFirewallRuleBackend(
        IFirewallRuleLifecycleBackend? lifecycleBackend = null,
        IFirewallRuleCreationBackend? creationBackend = null)
        : this(lifecycleBackend, creationBackend, ReadComItem)
    {
    }

    internal WindowsSystemFirewallRuleBackend(
        IFirewallRuleLifecycleBackend? lifecycleBackend,
        IFirewallRuleCreationBackend? creationBackend,
        Func<string, object?> readItem)
    {
        _readItem = readItem;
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

                case SystemFirewallRuleState.Missing:
                    break;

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

                default:
                    return SystemFirewallRuleOperationResult.Failure("Could not verify the existing system rule.");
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
                    SystemFirewallRuleMapper.IsAnyAddress(definition.RemoteAddresses)
                        ? string.Empty
                        : definition.RemoteAddresses,
                    string.Empty,
                    FirewallRuleCreationProfile.All,
                    "All"));

            return creationResult.Succeeded
                ? SystemFirewallRuleOperationResult.Success()
                : SystemFirewallRuleOperationResult.Failure(
                    creationResult.Error ?? "Failed to create firewall rule.");
        }
        catch (Exception ex) when (IsRuleAccessError(ex))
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
        catch (Exception ex) when (IsRuleAccessError(ex))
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
        catch (Exception ex) when (IsRuleAccessError(ex))
        {
            AppLog.Report($"[ERROR] GetRuleState ('{definition.Name}'): {FirewallRuleUpdateErrorMapper.DescribeHResult(ex.HResult)} Details: {ex.Message}");
            return SystemFirewallRuleState.Unknown;
        }
    }

    private static bool IsRuleAccessError(Exception ex) =>
        ex is COMException or InvalidOperationException or UnauthorizedAccessException or
            System.Security.SecurityException or IOException or InvalidCastException or InvalidComObjectException;

    private bool RuleExists(string ruleName)
    {
        INetFwRule2? rule = GetRuleByName(ruleName);
        if (rule == null)
        {
            return false;
        }

        Marshal.ReleaseComObject(rule);
        return true;
    }

    private SystemFirewallRuleState InspectRule(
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
            // COM port properties only apply to TCP and UDP (do not read them on an Any rule).
            bool usesPorts = rule.Protocol is 6 or 17;
            if (!SystemFirewallRuleMapper.HasSameShape(
                    definition,
                    rule.Direction,
                    rule.Action,
                    rule.Protocol,
                    rule.ApplicationName,
                    rule.serviceName,
                    rule.RemoteAddresses) ||
                !SystemFirewallRuleMapper.HasExpectedNetworkScope(
                    definition, rule.Profiles, rule.InterfaceTypes, rule.Interfaces, rule.LocalAddresses,
                    usesPorts ? rule.LocalPorts : null, usesPorts ? rule.RemotePorts : null))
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

    private INetFwRule2? GetRuleByName(string ruleName)
    {
        if (string.IsNullOrWhiteSpace(ruleName))
        {
            throw new InvalidOperationException("A system rule name is required.");
        }

        object? item;
        try
        {
            item = _readItem(ruleName);
        }
        catch (FileNotFoundException)
        {
            return null;
        }
        catch (COMException ex) when (ex.HResult == unchecked((int)0x80070002))
        {
            // INetFwRules.Item: HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND).
            return null;
        }

        if (item is INetFwRule2 rule)
        {
            return rule;
        }

        if (item != null && Marshal.IsComObject(item))
        {
            Marshal.ReleaseComObject(item);
        }

        throw new InvalidOperationException("Windows did not return a readable firewall rule.");
    }

    private static object? ReadComItem(string ruleName)
    {
        INetFwPolicy2? firewallPolicy = null;
        INetFwRules? rulesCollection = null;
        try
        {
            try
            {
                var policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2")
                    ?? throw new InvalidOperationException("Windows Firewall is unavailable.");
                firewallPolicy = (INetFwPolicy2?)Activator.CreateInstance(policyType)
                    ?? throw new InvalidOperationException("Could not access Windows Firewall policy.");
                rulesCollection = firewallPolicy.Rules
                    ?? throw new InvalidOperationException("Could not read the Windows Firewall rules collection.");
            }
            catch (Exception ex) when (ex is FileNotFoundException or COMException)
            {
                // A missing policy component is NOT a missing rule.
                throw new InvalidOperationException("Could not open the Windows Firewall rules collection.", ex);
            }

            return rulesCollection.Item(ruleName);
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
    /// Whether a live rule has the definition's direction, action and protocol, the same program
    /// (see <see cref="SameApplication"/>) and the same service short name.
    /// When <paramref name="remoteAddresses"/> is given, the remote address scope must match too,
    /// so a rule that was narrowed (or widened) by a later version is replaced instead of kept.
    /// </summary>
    public static bool HasSameShape(
        SystemFirewallRuleDefinition definition,
        NET_FW_RULE_DIRECTION_ direction,
        NET_FW_ACTION_ action,
        int protocol,
        string? applicationName,
        string? serviceName,
        string? remoteAddresses = null)
        => direction == ToComDirection(definition.Direction) &&
           action == ToComAction(definition.Action) &&
           protocol == ToComProtocol(definition.Protocol) &&
           SameApplication(applicationName, definition.ApplicationName) &&
           string.Equals(serviceName?.Trim() ?? "", definition.ServiceName?.Trim() ?? "", StringComparison.OrdinalIgnoreCase) &&
           (remoteAddresses is null || SameAddressScope(remoteAddresses, definition.RemoteAddresses));

    // Owned system definitions are created on every profile/interface with any local IP.
    // A rule for LAN only, or for another DHCP/DNS port, will not protect Wi-Fi in Lockdown.
    internal static bool HasExpectedNetworkScope(SystemFirewallRuleDefinition definition, int profiles,
        string? interfaceTypes, object? interfaces, string? localAddresses, string? localPorts, string? remotePorts)
    {
        const int domainPrivatePublic = 1 | 2 | 4;
        return (profiles & domainPrivatePublic) == domainPrivatePublic &&
               (string.IsNullOrWhiteSpace(interfaceTypes) || interfaceTypes.Trim().Equals("All", StringComparison.OrdinalIgnoreCase) ||
                TokenSet(interfaceTypes).SetEquals(["LAN", "Wireless", "RemoteAccess"])) &&
               (interfaces is null or DBNull || interfaces is Array { Length: 0 }) &&
               IsAnyAddress(localAddresses) &&
               (definition.Protocol is not (SystemFirewallRuleProtocol.Tcp or SystemFirewallRuleProtocol.Udp) ||
                (TokenSet(localPorts).SetEquals(TokenSet(definition.LocalPorts)) &&
                 TokenSet(remotePorts).SetEquals(TokenSet(definition.RemotePorts))));
    }

    private static HashSet<string> TokenSet(string? value)
        => new((string.IsNullOrWhiteSpace(value) ? "*" : value).Split(',',
            StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries), StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Compares a live rule's program with the definition's. Environment variables are expanded
    /// and case is ignored, because Windows may hand back "C:\WINDOWS\system32\svchost.exe" for
    /// "%SystemRoot%\System32\svchost.exe". A bare file name never matches a full path, so rules
    /// written by older versions with "svchost.exe" alone are replaced.
    /// </summary>
    public static bool SameApplication(string? live, string? defined)
    {
        bool liveEmpty = string.IsNullOrWhiteSpace(live);
        bool definedEmpty = string.IsNullOrWhiteSpace(defined);
        if (liveEmpty || definedEmpty)
        {
            return liveEmpty == definedEmpty;
        }

        string liveExpanded = Environment.ExpandEnvironmentVariables(live!.Trim());
        string definedExpanded = Environment.ExpandEnvironmentVariables(defined!.Trim());
        if (Path.IsPathFullyQualified(liveExpanded) != Path.IsPathFullyQualified(definedExpanded))
        {
            return false;
        }

        return string.Equals(liveExpanded, definedExpanded, StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsAnyAddress(string? addresses)
        => string.IsNullOrWhiteSpace(addresses) || addresses.Trim() == "*";

    /// <summary>
    /// Compares two RemoteAddresses values as sets. Keywords compare case-insensitively and
    /// IP addresses (also the ends of a range) are compared in canonical form, because Windows
    /// may hand back "2000::-3FFF:…" for a range that was written in lower case.
    /// </summary>
    public static bool SameAddressScope(string? left, string? right)
    {
        var leftSet = NormalizeAddressScope(left);
        var rightSet = NormalizeAddressScope(right);
        return leftSet.SetEquals(rightSet);
    }

    private static HashSet<string> NormalizeAddressScope(string? addresses)
    {
        var result = new HashSet<string>(StringComparer.Ordinal);
        if (IsAnyAddress(addresses))
        {
            result.Add("*");
            return result;
        }

        foreach (var token in addresses!.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (token == "*")
            {
                result.Clear();
                result.Add("*");
                return result;
            }

            result.Add(NormalizeAddressToken(token));
        }

        return result;
    }

    internal static string NormalizeAddressToken(string token)
    {
        int dash = token.IndexOf('-');
        if (dash > 0 &&
            System.Net.IPAddress.TryParse(token[..dash], out var start) &&
            System.Net.IPAddress.TryParse(token[(dash + 1)..], out var end))
        {
            return start.Equals(end)
                ? start.ToString().ToLowerInvariant()
                : $"{start}-{end}".ToLowerInvariant();
        }

        int slash = token.IndexOf('/');
        if (slash > 0 &&
            System.Net.IPAddress.TryParse(token[..slash], out var network) &&
            TryGetPrefixLength(token[(slash + 1)..], network, out int prefixLength))
        {
            // "a/len" and "a/mask" both describe the range of every address under the prefix.
            byte[] first = network.GetAddressBytes();
            byte[] last = (byte[])first.Clone();
            for (int bit = prefixLength; bit < first.Length * 8; bit++)
            {
                int index = bit / 8;
                byte mask = (byte)(0x80 >> (bit % 8));
                first[index] = (byte)(first[index] & ~mask);
                last[index] = (byte)(last[index] | mask);
            }

            var rangeStart = new System.Net.IPAddress(first);
            var rangeEnd = new System.Net.IPAddress(last);
            return rangeStart.Equals(rangeEnd)
                ? rangeStart.ToString().ToLowerInvariant()
                : $"{rangeStart}-{rangeEnd}".ToLowerInvariant();
        }

        return System.Net.IPAddress.TryParse(token, out var single)
            ? single.ToString().ToLowerInvariant()
            : token.ToLowerInvariant();
    }

    private static bool TryGetPrefixLength(string value, System.Net.IPAddress network, out int prefixLength)
    {
        int maxBits = network.GetAddressBytes().Length * 8;
        if (int.TryParse(value, out prefixLength))
        {
            return prefixLength >= 0 && prefixLength <= maxBits;
        }

        prefixLength = 0;
        if (!System.Net.IPAddress.TryParse(value, out var mask) ||
            mask.AddressFamily != network.AddressFamily)
        {
            return false;
        }

        bool seenZero = false;
        foreach (byte b in mask.GetAddressBytes())
        {
            for (int bit = 7; bit >= 0; bit--)
            {
                bool set = (b & (1 << bit)) != 0;
                if (set && seenZero)
                {
                    return false; // not a contiguous mask
                }

                if (set)
                {
                    prefixLength++;
                }
                else
                {
                    seenZero = true;
                }
            }
        }

        return true;
    }

    public static bool ToComEnabled(bool enabled)
        => enabled switch
        {
            true => true,
            false => false
        };
}
