using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using MinimalFirewall.TypedObjects;

namespace MinimalFirewall;

/// <summary>What deleting every rule of one executable would remove.</summary>
public sealed record ApplicationRuleDeletionPreview
{
    public string AppPath { get; init; } = string.Empty;
    public int MatchingRuleCount { get; init; }
    public int InboundRuleCount { get; init; }
    public int OutboundRuleCount { get; init; }
    public int AllowRuleCount { get; init; }
    public int BlockRuleCount { get; init; }
    public int MinimalFirewallRuleCount { get; init; }
    public int OtherRuleCount { get; init; }
    public IReadOnlyList<string> RuleNames { get; init; } = [];
    public IReadOnlyList<string> RuleTypes { get; init; } = [];
}

/// <summary>What replacing the rules of one executable in the chosen directions would remove.</summary>
public sealed record ApplicationRuleReplacementPreview
{
    public string AppPath { get; init; } = string.Empty;
    public Directions Directions { get; init; }
    public string Action { get; init; } = string.Empty;
    public int MatchingRuleCount { get; init; }
    public int InboundRuleCount { get; init; }
    public int OutboundRuleCount { get; init; }
    public bool IncludesThirdPartyRules { get; init; }
    public IReadOnlyList<string> Profiles { get; init; } = [];
    public IReadOnlyList<string> Protocols { get; init; } = [];
    public IReadOnlyList<string> LocalPorts { get; init; } = [];
    public IReadOnlyList<string> RemotePorts { get; init; } = [];
    public IReadOnlyList<string> LocalAddresses { get; init; } = [];
    public IReadOnlyList<string> RemoteAddresses { get; init; } = [];
    public IReadOnlyList<string> Services { get; init; } = [];
}

/// <summary>
/// Previews and performs application-wide rule replacement and deletion, and exact single-rule
/// deletion. Every change is checked against a fresh read of the firewall; a failed replacement
/// removes what it created and restores the original rules. Uses only the COM-free backends.
/// </summary>
public sealed class ApplicationRuleReplacementService
{
    internal const int DirectionInbound = 1;
    internal const int DirectionOutbound = 2;
    internal const int ProtocolAny = 256;

    private readonly IFirewallRuleQueryBackend _queryBackend;
    private readonly IFirewallRuleLifecycleBackend _lifecycleBackend;
    private readonly IFirewallRuleCreationBackend _creationBackend;
    private readonly Func<string, bool> _fileExists;

    public ApplicationRuleReplacementService(
        IFirewallRuleQueryBackend queryBackend,
        IFirewallRuleLifecycleBackend lifecycleBackend,
        IFirewallRuleCreationBackend creationBackend,
        Func<string, bool>? fileExists = null)
    {
        _queryBackend = queryBackend ?? throw new ArgumentNullException(nameof(queryBackend));
        _lifecycleBackend = lifecycleBackend ?? throw new ArgumentNullException(nameof(lifecycleBackend));
        _creationBackend = creationBackend ?? throw new ArgumentNullException(nameof(creationBackend));
        _fileExists = fileExists ?? File.Exists;
    }

    public ApplicationRuleDeletionPreview PreviewDeletion(string appPath)
    {
        string path = RequireExecutablePath(appPath);
        var rules = GetRulesFor(path, Directions.Incoming | Directions.Outgoing);

        return new ApplicationRuleDeletionPreview
        {
            AppPath = path,
            MatchingRuleCount = rules.Count,
            InboundRuleCount = rules.Count(r => r.Direction == DirectionInbound),
            OutboundRuleCount = rules.Count(r => r.Direction == DirectionOutbound),
            AllowRuleCount = rules.Count(r => r.IsAllow),
            BlockRuleCount = rules.Count(r => !r.IsAllow),
            MinimalFirewallRuleCount = rules.Count(r => MfwRuleGroups.IsMfwGroup(r.Grouping)),
            OtherRuleCount = rules.Count(r => !MfwRuleGroups.IsMfwGroup(r.Grouping)),
            RuleNames = rules.Select(r => DisplayValue(r.Name))
                .OrderBy(n => n, StringComparer.OrdinalIgnoreCase)
                .ToList(),
            RuleTypes = DistinctSummary(rules.Select(DescribeRuleType))
        };
    }

    public ApplicationRuleReplacementPreview PreviewReplacement(string appPath, Directions directions, string action)
    {
        string path = RequireExecutablePath(appPath);
        ValidateDirectionsAndAction(directions, action);
        var rules = GetRulesFor(path, directions);

        return new ApplicationRuleReplacementPreview
        {
            AppPath = path,
            Directions = directions,
            Action = NormalizeAction(action),
            MatchingRuleCount = rules.Count,
            InboundRuleCount = rules.Count(r => r.Direction == DirectionInbound),
            OutboundRuleCount = rules.Count(r => r.Direction == DirectionOutbound),
            IncludesThirdPartyRules = rules.Any(r => !MfwRuleGroups.IsMfwGroup(r.Grouping)),
            Profiles = DistinctSummary(rules.Select(r => ProfilesToDisplayText(r.Profiles))),
            Protocols = DistinctSummary(rules.Select(r => ProtocolToDisplayText(r.Protocol))),
            LocalPorts = DistinctSummary(rules.Select(r => DisplayValue(r.LocalPorts))),
            RemotePorts = DistinctSummary(rules.Select(r => DisplayValue(r.RemotePorts))),
            LocalAddresses = DistinctSummary(rules.Select(r => DisplayValue(r.LocalAddresses))),
            RemoteAddresses = DistinctSummary(rules.Select(r => DisplayValue(r.RemoteAddresses))),
            Services = DistinctSummary(rules.Select(r =>
                string.IsNullOrWhiteSpace(r.ServiceName) ? "(application rule)" : r.ServiceName))
        };
    }

    /// <summary>
    /// Deletes every rule for the executable, exactly as read, then checks none remain.
    /// </summary>
    public void DeleteAllRulesForApplication(string appPath)
    {
        string path = RequireExecutablePath(appPath);
        var rules = GetRulesFor(path, Directions.Incoming | Directions.Outgoing);
        if (rules.Count == 0)
        {
            return;
        }

        RequireNames(rules);
        DeleteExact(rules);

        int left = GetRulesFor(path, Directions.Incoming | Directions.Outgoing).Count;
        if (left > 0)
        {
            throw new InvalidOperationException(
                $"{left} matching firewall rule(s) remained after application-wide deletion. " +
                "Refresh the rule list and review the remaining rules.");
        }
    }

    /// <summary>
    /// Replaces every rule of the executable in the chosen directions with one Minimal Firewall
    /// rule per direction. On any failure the created rules are removed and the originals restored.
    /// </summary>
    public void ReplaceApplicationRules(string appPath, Directions directions, string action)
    {
        string path = RequireExecutablePath(appPath);
        ValidateDirectionsAndAction(directions, action);

        if (!_fileExists(path) &&
            !path.Contains("WindowsApps", StringComparison.OrdinalIgnoreCase) &&
            !path.Contains("SystemApps", StringComparison.OrdinalIgnoreCase))
        {
            throw new FileNotFoundException(
                "The executable no longer exists. No firewall rules were changed.", path);
        }

        var originals = GetRulesFor(path, directions);
        if (originals.Any(r => !string.IsNullOrWhiteSpace(r.LocalAppPackageId) ||
                r.Description.StartsWith(MFWConstants.UwpDescriptionPrefix, StringComparison.OrdinalIgnoreCase)))
            throw new NotSupportedException(FirewallRuleCreationMapper.PackageScopeUnavailable);
        RequireNames(originals);

        var replacements = BuildReplacements(path, directions, NormalizeAction(action));
        var allNames = new HashSet<string>(
            GetAllRules().Where(r => !originals.Contains(r)).Select(r => r.Name),
            StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < replacements.Count; i++)
        {
            string name = replacements[i].Name;
            int suffix = 2;
            while (allNames.Contains(name))
            {
                name = $"{replacements[i].Name} ({suffix++})";
            }

            allNames.Add(name);
            replacements[i] = replacements[i] with { Name = name };
        }

        var created = new List<FirewallRuleCreationDefinition>();
        bool originalsRemoved = false;

        try
        {
            if (originals.Count > 0)
            {
                DeleteExact(originals);
                originalsRemoved = true;

                int left = GetRulesFor(path, directions).Count;
                if (left != 0)
                {
                    throw new InvalidOperationException(
                        $"{left} matching firewall rule(s) remained after deletion.");
                }
            }

            foreach (var replacement in replacements)
            {
                var result = _creationBackend.CreateRule(replacement);
                if (!result.Succeeded)
                {
                    throw new InvalidOperationException(
                        result.Error ?? $"Could not create replacement rule '{replacement.Name}'.");
                }

                created.Add(replacement);
            }

            VerifyReplacement(path, directions, replacements);
        }
        catch (Exception replacementError) when (replacementError is not OutOfMemoryException)
        {
            var rollbackErrors = Rollback(path, directions, originals, originalsRemoved, created);

            if (rollbackErrors.Count == 0)
            {
                throw new InvalidOperationException(
                    "The replacement failed. The original firewall rules were restored. " +
                    $"Details: {replacementError.Message}",
                    replacementError);
            }

            throw new InvalidOperationException(
                $"The replacement failed and rollback was incomplete. Original error: {replacementError.Message}" +
                Environment.NewLine + Environment.NewLine +
                string.Join(Environment.NewLine, rollbackErrors.Take(5)),
                replacementError);
        }
    }

    /// <summary>
    /// Deletes the one live rule that equals <paramref name="selected"/>. Refuses when no rule or
    /// several indistinguishable rules match, so a shared name never deletes the wrong rule.
    /// </summary>
    public bool TryDeleteExactRule(FirewallRuleSnapshot selected, out string errorMessage)
    {
        errorMessage = string.Empty;
        if (selected == null)
        {
            errorMessage = "The selected rule definition was missing.";
            return false;
        }

        if (selected.Direction is not (DirectionInbound or DirectionOutbound))
        {
            errorMessage = "The selected row does not identify exactly one inbound or outbound Windows Firewall rule.";
            return false;
        }

        try
        {
            int matches = GetAllRules().Count(r => r == selected);
            if (matches == 0)
            {
                errorMessage =
                    $"No current Windows Firewall rule named '{selected.Name}' still matches the selected rule. " +
                    "Refresh the rule list and try again.";
                return false;
            }

            if (matches > 1)
            {
                errorMessage =
                    $"Windows Firewall contains {matches} indistinguishable copies of '{selected.Name}'. " +
                    "Minimal Firewall cannot tell which copy was selected. No rule was deleted.";
                return false;
            }

            DeleteExact([selected]);

            if (GetAllRules().Any(r => r == selected))
            {
                errorMessage = "The selected firewall rule remained after deletion.";
                return false;
            }

            return true;
        }
        catch (InvalidOperationException ex)
        {
            errorMessage = $"The selected rule could not be deleted safely: {ex.Message}";
            return false;
        }
    }

    internal static List<FirewallRuleCreationDefinition> BuildReplacements(
        string appPath,
        Directions directions,
        string action)
    {
        string appName = Path.GetFileNameWithoutExtension(appPath);
        var creationAction = action == "Allow" ? FirewallRuleCreationAction.Allow : FirewallRuleCreationAction.Block;
        var replacements = new List<FirewallRuleCreationDefinition>();

        void Add(Directions direction, FirewallRuleCreationDirection creationDirection, string name)
        {
            if (!directions.HasFlag(direction))
            {
                return;
            }

            replacements.Add(new FirewallRuleCreationDefinition(
                $"{appName} - {name}",
                $"Replaced application-wide by Minimal Firewall: {action} {name}.",
                true,
                MFWConstants.MainRuleGroup,
                ProtocolAny,
                creationAction,
                creationDirection,
                string.Empty,
                appPath,
                string.Empty,
                string.Empty,
                "*",
                "*",
                string.Empty,
                FirewallRuleCreationProfile.All,
                "All"));
        }

        Add(Directions.Outgoing, FirewallRuleCreationDirection.Outgoing, "Outbound");
        Add(Directions.Incoming, FirewallRuleCreationDirection.Incoming, "Inbound");
        return replacements;
    }

    internal static FirewallRuleCreationDefinition ToCreationDefinition(FirewallRuleSnapshot snapshot) =>
        new(
            snapshot.Name,
            snapshot.Description,
            snapshot.IsEnabled,
            snapshot.Grouping,
            snapshot.Protocol,
            snapshot.IsAllow ? FirewallRuleCreationAction.Allow : FirewallRuleCreationAction.Block,
            snapshot.Direction == DirectionInbound
                ? FirewallRuleCreationDirection.Incoming
                : FirewallRuleCreationDirection.Outgoing,
            snapshot.ServiceName,
            snapshot.ApplicationName,
            snapshot.LocalPorts,
            snapshot.RemotePorts,
            snapshot.LocalAddresses,
            snapshot.RemoteAddresses,
            snapshot.IcmpTypesAndCodes,
            ToCreationProfile(snapshot.Profiles),
            string.IsNullOrWhiteSpace(snapshot.InterfaceTypes) ? "All" : snapshot.InterfaceTypes);

    internal static FirewallRuleCreationProfile ToCreationProfile(int profiles)
    {
        int known = profiles & 7;
        return profiles == 0 || known == 7 || profiles == int.MaxValue
            ? FirewallRuleCreationProfile.All
            : (FirewallRuleCreationProfile)known;
    }

    internal static string NormalizeRulePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return string.Empty;
        }

        string trimmed = path.Trim().Trim('"');
        try
        {
            return trimmed.Contains('%') ? Environment.ExpandEnvironmentVariables(trimmed) : trimmed;
        }
        catch (ArgumentException)
        {
            return trimmed;
        }
    }

    internal static string ProfilesToDisplayText(int profiles)
    {
        if (profiles == 0 || profiles == int.MaxValue || (profiles & 7) == 7)
        {
            return "All";
        }

        var names = new List<string>();
        if ((profiles & 1) != 0) names.Add("Domain");
        if ((profiles & 2) != 0) names.Add("Private");
        if ((profiles & 4) != 0) names.Add("Public");
        return names.Count == 0 ? profiles.ToString() : string.Join(", ", names);
    }

    internal static string ProtocolToDisplayText(int protocol) => protocol switch
    {
        1 => "ICMPv4",
        6 => "TCP",
        17 => "UDP",
        58 => "ICMPv6",
        ProtocolAny => "Any",
        _ => protocol.ToString()
    };

    private List<string> Rollback(
        string path,
        Directions directions,
        List<FirewallRuleSnapshot> originals,
        bool originalsRemoved,
        List<FirewallRuleCreationDefinition> created)
    {
        var errors = new List<string>();

        if (created.Count > 0)
        {
            try
            {
                var createdNames = new HashSet<string>(created.Select(c => c.Name), StringComparer.OrdinalIgnoreCase);
                var toRemove = GetRulesFor(path, directions).Where(r => createdNames.Contains(r.Name)).ToList();
                if (toRemove.Count > 0)
                {
                    DeleteExact(toRemove);
                }
            }
            catch (InvalidOperationException ex)
            {
                errors.Add($"Could not remove the replacement rules: {ex.Message}");
            }
        }

        if (!originalsRemoved)
        {
            return errors;
        }

        foreach (var original in originals)
        {
            var result = _creationBackend.CreateRule(ToCreationDefinition(original));
            if (!result.Succeeded)
            {
                errors.Add($"Could not restore '{original.Name}': {result.Error}");
            }
        }

        try
        {
            var restoredNames = GetRulesFor(path, directions).Select(r => r.Name).ToList();
            foreach (var original in originals)
            {
                int index = restoredNames.FindIndex(n => string.Equals(n, original.Name, StringComparison.OrdinalIgnoreCase));
                if (index < 0)
                {
                    errors.Add($"Rule '{original.Name}' is missing after restoration.");
                    continue;
                }

                restoredNames.RemoveAt(index);
            }
        }
        catch (InvalidOperationException ex)
        {
            errors.Add("Could not verify restoration: " + ex.Message);
        }

        return errors;
    }

    private void VerifyReplacement(string path, Directions directions, List<FirewallRuleCreationDefinition> expected)
    {
        var actual = GetRulesFor(path, directions);
        if (actual.Count != expected.Count)
        {
            throw new InvalidOperationException(
                $"Replacement verification expected {expected.Count} rule(s), but Windows Firewall returned {actual.Count}.");
        }

        foreach (var rule in expected)
        {
            int direction = rule.Direction == FirewallRuleCreationDirection.Incoming ? DirectionInbound : DirectionOutbound;
            bool isAllow = rule.Action == FirewallRuleCreationAction.Allow;
            if (!actual.Any(a =>
                    string.Equals(a.Name, rule.Name, StringComparison.OrdinalIgnoreCase) &&
                    a.Direction == direction &&
                    a.IsAllow == isAllow &&
                    a.IsEnabled &&
                    a.Protocol == ProtocolAny &&
                    string.IsNullOrWhiteSpace(a.ServiceName)))
            {
                throw new InvalidOperationException(
                    $"Replacement rule '{rule.Name}' could not be verified after creation.");
            }
        }
    }

    private void DeleteExact(IReadOnlyList<FirewallRuleSnapshot> rules)
    {
        var result = _lifecycleBackend.DeleteExactRules(rules);
        if (!result.Succeeded)
        {
            throw new InvalidOperationException(result.Error ?? "The firewall rules could not be deleted.");
        }
    }

    private List<FirewallRuleSnapshot> GetRulesFor(string normalizedPath, Directions directions) =>
        GetAllRules()
            .Where(r =>
                string.Equals(NormalizeRulePath(r.ApplicationName), normalizedPath, StringComparison.OrdinalIgnoreCase) &&
                DirectionMatches(r.Direction, directions))
            .ToList();

    private List<FirewallRuleSnapshot> GetAllRules()
    {
        var result = _queryBackend.GetAllRuleSnapshots();
        if (!result.Succeeded || result.Value == null)
        {
            throw new InvalidOperationException(result.Error ?? "The firewall rules could not be read.");
        }

        if (result.RuleFailures.Count > 0)
        {
            // An unreadable rule might belong to this application: never act on a partial view.
            throw new InvalidOperationException(
                $"{result.RuleFailures.Count} firewall rule(s) could not be read. No rules were changed.");
        }

        return [.. result.Value];
    }

    private static bool DirectionMatches(int direction, Directions requested) =>
        (requested.HasFlag(Directions.Incoming) && direction == DirectionInbound) ||
        (requested.HasFlag(Directions.Outgoing) && direction == DirectionOutbound);

    private static string RequireExecutablePath(string? appPath)
    {
        string path = NormalizeRulePath(appPath);
        if (string.IsNullOrWhiteSpace(path) || path == "*" || path.StartsWith('@') || path.Contains('*') ||
            !Path.IsPathFullyQualified(path))
        {
            throw new InvalidOperationException("A fully qualified executable path is required.");
        }

        return path;
    }

    private static void ValidateDirectionsAndAction(Directions directions, string action)
    {
        if (directions == 0 || (directions & ~(Directions.Incoming | Directions.Outgoing)) != 0)
        {
            throw new InvalidOperationException("Choose inbound, outbound, or both directions.");
        }

        _ = NormalizeAction(action);
    }

    private static string NormalizeAction(string? action)
    {
        if (string.Equals(action, "Allow", StringComparison.OrdinalIgnoreCase))
        {
            return "Allow";
        }

        if (string.Equals(action, "Block", StringComparison.OrdinalIgnoreCase))
        {
            return "Block";
        }

        throw new InvalidOperationException("The replacement action must be Allow or Block.");
    }

    private static void RequireNames(IEnumerable<FirewallRuleSnapshot> rules)
    {
        if (rules.Any(r => string.IsNullOrWhiteSpace(r.Name)))
        {
            throw new InvalidOperationException(
                "At least one matching rule has no usable name. No firewall rules were changed.");
        }
    }

    private static string DescribeRuleType(FirewallRuleSnapshot rule)
    {
        string owner = MfwRuleGroups.IsMfwGroup(rule.Grouping) ? "Minimal Firewall" : "Windows, manual, or third-party";
        string target = string.IsNullOrWhiteSpace(rule.ServiceName) ? "application" : "service-scoped application";
        string direction = rule.Direction == DirectionInbound ? "inbound" : "outbound";
        string action = rule.IsAllow ? "Allow" : "Block";
        return $"{owner}: {direction} {action} {target}";
    }

    private static string DisplayValue(string? value) =>
        string.IsNullOrWhiteSpace(value) ? "*" : value.Trim();

    private static IReadOnlyList<string> DistinctSummary(IEnumerable<string> values) =>
        values.Where(v => !string.IsNullOrWhiteSpace(v))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(v => v, StringComparer.OrdinalIgnoreCase)
            .ToList();
}
