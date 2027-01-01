using MinimalFirewall.TypedObjects;

namespace MinimalFirewall;

/// <summary>
/// Replaces edited rules without a moment in which neither version exists: the new rules are
/// created and read back before the old ones are deleted. Any failure leaves the old rules in place.
/// </summary>
internal sealed class VerifiedRuleReplacement(IFirewallRuleQueryBackend query, IFirewallRuleLifecycleBackend lifecycle,
    IFirewallRuleCreationBackend creation)
{
    private const string OriginalsKept = " The original rules were kept.";

    private List<FirewallRuleSnapshot> Read()
    {
        var read = query.GetAllRuleSnapshots();
        if (!read.Succeeded || read.Value is null || read.RuleFailures.Count != 0)
            throw new InvalidOperationException("Could not read a complete firewall rule list.", read.Exception);
        return [.. read.Value];
    }

    private static List<FirewallRuleCreationDefinition> Plan(AdvancedRuleViewModel updated)
    {
        const Directions both = Directions.Incoming | Directions.Outgoing;
        if (!updated.Name.StartsWith("MFW - ", StringComparison.OrdinalIgnoreCase))
            updated.Name = "MFW - " + updated.Name;
        updated.ApplicationName = PathResolver.NormalizePath(updated.ApplicationName);

        // A Windows rule has one direction, so "both" becomes two rules.
        var (name, directions) = (updated.Name, updated.Direction);
        var definitions = new List<FirewallRuleCreationDefinition>();
        try
        {
            foreach (var direction in new[] { Directions.Incoming, Directions.Outgoing })
            {
                if (!directions.HasFlag(direction)) continue;
                string suffix = directions == both ? $" - {direction}" : string.Empty;
                updated.Direction = direction;
                updated.Name = name.EndsWith(suffix) ? name : name + suffix;
                definitions.Add(FirewallRuleCreationMapper.FromViewModel(updated, updated.InterfaceTypes, updated.IcmpTypesAndCodes));
            }
        }
        finally
        {
            (updated.Name, updated.Direction) = (name, directions);
        }

        return definitions;
    }

    // Block wins over Allow, so an Allow for a program also removes its general block rules.
    private static bool IsGeneralBlock(FirewallRuleSnapshot rule, AdvancedRuleViewModel updated) =>
        updated.Status == "Allow" && !string.IsNullOrWhiteSpace(updated.ApplicationName) &&
        MfwRuleGroups.IsMfwGroup(rule.Grouping) && !rule.IsAllow && rule.Protocol == ProtocolTypes.Any.Value &&
        rule.LocalPorts == "*" && rule.RemotePorts == "*" &&
        string.Equals(PathResolver.NormalizePath(rule.ApplicationName), updated.ApplicationName, StringComparison.OrdinalIgnoreCase);

    internal void Apply(IReadOnlyList<FirewallRuleSnapshot> originals, AdvancedRuleViewModel updated)
    {
        // The editor does not show the account limit. Keep it instead of opening the rule to everyone.
        if (string.IsNullOrEmpty(updated.LocalUser))
            updated.LocalUser = originals.Select(rule => rule.LocalUser).FirstOrDefault(user => !string.IsNullOrEmpty(user)) ?? string.Empty;
        var plan = Plan(updated);
        var before = Read();
        var receipts = new HashSet<FirewallRuleSnapshot>();
        bool removing = false;
        try
        {
            foreach (var definition in plan)
            {
                var result = creation.CreateImportRule(definition);
                if (!result.Succeeded || result.AppliedRule is null)
                    throw new InvalidOperationException($"Rule '{definition.Name}' could not be created: {result.Error ?? "creation could not be verified"}");
                receipts.Add(result.AppliedRule);
            }

            var staged = Read();
            if (VerifiedRuleImport.ExceptCopies(receipts, staged).Count != 0)
                throw new InvalidOperationException("Windows Firewall did not store the new rule as requested.");

            // An unchanged direction reuses its original rule, which must then stay.
            var obsolete = originals
                .Concat(before.Where(rule => IsGeneralBlock(rule, updated) && !originals.Contains(rule)))
                .Where(rule => !receipts.Contains(rule))
                .ToList();
            if (obsolete.Count == 0) return;

            removing = true;
            var deletion = lifecycle.DeleteExactRules(obsolete);
            if (!deletion.Succeeded)
                throw new InvalidOperationException(deletion.Error ?? "The previous rules could not be removed.", deletion.Exception);
        }
        catch (Exception failure) when (failure is not OutOfMemoryException)
        {
            throw new InvalidOperationException(failure.Message + Undo(before, plan, removing), failure);
        }
    }

    /// <summary>Removes only what this run added, and only while the previous rules are all still there.</summary>
    private string Undo(List<FirewallRuleSnapshot> before, List<FirewallRuleCreationDefinition> plan, bool removing)
    {
        try
        {
            var current = Read();
            if (removing && VerifiedRuleImport.ExceptCopies(before, current).Count != 0)
                return " Some previous rules are gone, so the new rules were kept. Refresh and check the rule list.";

            var added = VerifiedRuleImport.ExceptCopies(current, before)
                .Where(rule => plan.Any(definition => definition.Name == rule.Name && definition.Grouping == rule.Grouping))
                .ToList();
            if (added.Count == 0) return OriginalsKept;

            var deletion = lifecycle.DeleteExactRules(added);
            return deletion.Succeeded
                ? OriginalsKept
                : OriginalsKept + " The new rules could not be removed again: " + deletion.Error;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return " The result could not be checked: " + ex.Message + " Refresh and check the rule list.";
        }
    }
}
