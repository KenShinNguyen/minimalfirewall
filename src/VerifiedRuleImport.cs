using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using MinimalFirewall.TypedObjects;

namespace MinimalFirewall;

/// <summary>One serialized import. Install and check all requested rules before removing any old ones.</summary>
internal sealed class VerifiedRuleImport(IFirewallRuleQueryBackend query, IFirewallRuleLifecycleBackend lifecycle,
    IFirewallRuleCreationBackend creation, WildcardRuleService wildcards)
{
    internal static bool Protected(string name) =>
        FirewallActionsService.IsBlockAllRuleName(name) ||
        name.StartsWith(FirewallActionsService.TemporaryRulePrefix, StringComparison.OrdinalIgnoreCase) ||
        name.StartsWith(FirewallActionsService.SystemRulePrefix, StringComparison.OrdinalIgnoreCase);

    // Microsoft Store rules cannot be recreated, so an import must leave existing ones alone.
    private static bool Eligible(FirewallRuleSnapshot rule) =>
        MfwRuleGroups.IsMfwGroup(rule.Grouping) && !Protected(rule.Name) && !FirewallPackageScope.HasScope(rule);

    private List<FirewallRuleSnapshot> Read()
    {
        var read = query.GetAllRuleSnapshots();
        if (!read.Succeeded || read.Value is null || read.RuleFailures.Count != 0)
            throw new InvalidOperationException("Could not read a complete firewall snapshot.");
        return read.Value.Where(Eligible).ToList();
    }

    // Multiset subtraction: rules with identical names can have entirely different meanings.
    internal static List<FirewallRuleSnapshot> ExceptCopies(IEnumerable<FirewallRuleSnapshot> left, IEnumerable<FirewallRuleSnapshot> right)
    {
        var counts = right.CountBy(r => r).ToDictionary(kv => kv.Key, kv => kv.Value);
        var missing = new List<FirewallRuleSnapshot>();
        foreach (var rule in left)
        {
            if (counts.TryGetValue(rule, out int count) && count > 0) counts[rule] = count - 1;
            else missing.Add(rule);
        }
        return missing;
    }

    private void Delete(IReadOnlyList<FirewallRuleSnapshot> rules)
    {
        if (rules.Count == 0) return;
        var result = lifecycle.DeleteExactRules(rules);
        if (!result.Succeeded) throw new InvalidOperationException(result.Error ?? "Exact rule deletion failed.", result.Exception);
    }

    private static List<FirewallRuleCreationDefinition> Plan(ExportContainer data)
    {
        var definitions = new List<FirewallRuleCreationDefinition>();
        foreach (var rule in data.AdvancedRules)
        {
            if (TemporaryGrantGuard.IsReserved(rule)) throw new InvalidDataException(TemporaryGrantGuard.Message);
            if (Protected(rule.Name)) throw new InvalidDataException($"Protected rule cannot be imported: {rule.Name}");
            if (string.IsNullOrWhiteSpace(rule.Grouping)) rule.Grouping = MFWConstants.MainRuleGroup;
            if (!MfwRuleGroups.IsMfwGroup(rule.Grouping)) throw new InvalidDataException($"Rule '{rule.Name}' belongs to an unmanaged group.");
            string name = rule.Name.StartsWith("MFW - ", StringComparison.OrdinalIgnoreCase) ? rule.Name : "MFW - " + rule.Name;
            if (Protected(name)) throw new InvalidDataException($"Protected rule cannot be imported: {name}");
            rule.ApplicationName = PathResolver.NormalizePath(PathResolver.ConvertFromEnvironmentPath(rule.ApplicationName));
            if (rule.ApplicationName.Length > 0 && !PathResolver.IsKernelProgram(rule.ApplicationName) && !File.Exists(rule.ApplicationName))
                throw new InvalidDataException($"Rule '{name}': the program was not found or is not readable: {rule.ApplicationName}. No firewall rules were changed.");
            var flags = rule.Direction;
            foreach (var direction in new[] { Directions.Incoming, Directions.Outgoing })
            {
                if (!flags.HasFlag(direction)) continue;
                rule.Direction = direction;
                rule.Name = flags == direction ? name : $"{name} - {direction}";
                definitions.Add(FirewallRuleCreationMapper.FromViewModel(rule, rule.InterfaceTypes, rule.IcmpTypesAndCodes));
            }
        }
        return definitions;
    }

    internal void Apply(ExportContainer data, bool replace)
    {
        // Everything usable was skipped: replacing would only delete the current rules.
        if (replace && data.SkippedPackageRules > 0 && data.AdvancedRules.Count == 0 && data.WildcardRules.Count == 0)
            throw new InvalidDataException("This backup only contains Microsoft Store rules, which cannot be restored. No rules were changed.");

        var plan = Plan(data);
        var priorWild = wildcards.GetRules();
        var nextWild = replace ? new List<WildcardRule>() : priorWild.ToList();
        foreach (var item in data.WildcardRules)
        {
            item.FolderPath = PathResolver.ConvertFromEnvironmentPath(item.FolderPath);
            var match = nextWild.Find(other => WildcardRuleService.SameTarget(other, item));
            if (match is null) nextWild.Add(item);
            else if (!WildcardRuleService.RulesEqual(match, item))
                throw new InvalidDataException($"Conflicting wildcard definitions for '{item.FolderPath}' / '{item.ExeName}'.");
        }

        var originals = Read();
        var receipts = new HashSet<FirewallRuleSnapshot>();
        bool wildWritten = false;
        bool removingOriginals = false;
        bool originalsRemoved = false;
        try
        {
            foreach (var definition in plan.Distinct())
            {
                var result = creation.CreateImportRule(definition);
                if (!result.Succeeded || result.AppliedRule is null)
                    throw new InvalidOperationException($"Rule '{definition.Name}': {result.Error ?? "creation could not be verified"}.");
                receipts.Add(result.AppliedRule);
            }
            var staged = Read();
            if (ExceptCopies(receipts, staged).Count != 0 || ExceptCopies(originals, staged).Count != 0)
                throw new InvalidOperationException("The staged rules do not match the requested rules or originals.");
            var introduced = ExceptCopies(staged, originals);
            if (ExceptCopies(introduced, receipts).Count != 0)
                throw new InvalidOperationException("Managed rules changed outside this import. Refusing to replace them.");
            wildcards.ReplaceForImport(priorWild, nextWild);
            wildWritten = true;
            var obsolete = replace ? ExceptCopies(staged, receipts) : [];
            removingOriginals = obsolete.Count > 0;
            Delete(obsolete);
            originalsRemoved = removingOriginals;
            var expected = replace ? receipts.ToList() : staged;
            var after = Read();
            if (ExceptCopies(expected, after).Count != 0 || ExceptCopies(after, expected).Count != 0)
                throw new InvalidOperationException("Firewall readback did not match the complete import.");
        }
        catch (Exception failure) when (failure is not OutOfMemoryException)
        {
            var problems = new List<string>();
            // Once exact removal committed, staged rules are the only verified working set.
            // Never delete them merely because a subsequent read failed or another actor changed a rule.
            if (originalsRemoved)
                throw new InvalidOperationException("Replacement was applied but final verification failed. Imported rules were kept; refresh and inspect before retrying. " + failure.Message, failure);
            if (removingOriginals)
            {
                bool originalsIntact = false;
                try { originalsIntact = ExceptCopies(originals, Read()).Count == 0; }
                catch (Exception e) { problems.Add(e.Message); }
                if (!originalsIntact)
                    throw new InvalidOperationException("Rollback incomplete or could not be verified. Staged rules were kept to avoid losing both rule sets. " + failure.Message + " " + string.Join("; ", problems), failure);
            }
            if (wildWritten)
            {
                try { wildcards.ReplaceForImport(nextWild, priorWild); }
                catch (Exception e) { problems.Add("wildcard restore: " + e.Message); }
            }
            try
            {
                // Remove only introduced definitions with receipts, never all rules by name or group.
                var extras = ExceptCopies(Read(), originals).Where(receipts.Contains).ToList();
                Delete(extras);
                var after = Read();
                if (ExceptCopies(originals, after).Count != 0 || ExceptCopies(after, originals).Count != 0)
                    problems.Add("managed firewall rules no longer match the pre-import snapshot");
            }
            catch (Exception e) { problems.Add("rule restore: " + e.Message); }
            string recovery = problems.Count == 0 ? "Original rules are intact." : "Rollback incomplete: " + string.Join("; ", problems);
            throw new InvalidOperationException($"Import failed: {failure.Message} {recovery}", failure);
        }
    }
}
