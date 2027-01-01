namespace MinimalFirewall;

/// <summary>
/// Finds Minimal Firewall rules that exist more than once with identical settings
/// (ported from upstream deminimis/minimalfirewall #222). COM-free: works on snapshots.
/// </summary>
public static class DuplicateRuleCleanup
{
    /// <summary>
    /// The extra copies to delete: for each set of identical MFW rules, every copy but the first.
    /// The rule name must match too: the snapshot does not carry every Windows Firewall property
    /// (such as edge traversal), so equal names guard against merging rules that only look alike.
    /// </summary>
    public static List<FirewallRuleSnapshot> FindExtraCopies(IEnumerable<FirewallRuleSnapshot> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);

        var groups = new List<List<FirewallRuleSnapshot>>();
        foreach (var rule in rules.Where(r => MfwRuleGroups.IsMfwGroup(r.Grouping)))
        {
            var group = groups.FirstOrDefault(g => AreDuplicates(g[0], rule));
            if (group == null)
            {
                groups.Add([rule]);
            }
            else
            {
                group.Add(rule);
            }
        }

        return groups.Where(g => g.Count > 1).SelectMany(g => g.Skip(1)).ToList();
    }

    /// <summary>Whether two rules are copies of each other.</summary>
    public static bool AreDuplicates(FirewallRuleSnapshot left, FirewallRuleSnapshot right)
    {
        static bool Same(string? a, string? b) =>
            string.Equals(Normalize(a), Normalize(b), StringComparison.OrdinalIgnoreCase);

        return Same(left.Name, right.Name) &&
               Same(left.Description, right.Description) &&
               Same(ApplicationRuleReplacementService.NormalizeRulePath(left.ApplicationName),
                    ApplicationRuleReplacementService.NormalizeRulePath(right.ApplicationName)) &&
               Same(left.ServiceName, right.ServiceName) &&
               Same(left.LocalAppPackageId, right.LocalAppPackageId) &&
               Same(left.LocalUser, right.LocalUser) &&
               left.Protocol == right.Protocol &&
               Same(left.LocalPorts, right.LocalPorts) &&
               Same(left.RemotePorts, right.RemotePorts) &&
               Same(left.IcmpTypesAndCodes, right.IcmpTypesAndCodes) &&
               Same(left.LocalAddresses, right.LocalAddresses) &&
               Same(left.RemoteAddresses, right.RemoteAddresses) &&
               left.Direction == right.Direction &&
               left.IsAllow == right.IsAllow &&
               left.IsEnabled == right.IsEnabled &&
               left.Profiles == right.Profiles &&
               Same(left.Grouping, right.Grouping) &&
               Same(left.InterfaceTypes, right.InterfaceTypes);
    }

    private static string Normalize(string? value) => (value ?? string.Empty).Trim();
}
