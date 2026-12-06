using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using MinimalFirewall.TypedObjects;
using Xunit;

namespace MinimalFirewall.Tests;

/// <summary>Coverage for the application-wide replace / delete pipeline ported from upstream #177/#214.</summary>
public sealed class ApplicationRuleReplacementServiceTests
{
    private const string AppPath = @"C:\Apps\tool.exe";
    private const string OtherPath = @"C:\Apps\other.exe";

    [Fact]
    public void PreviewReplacement_SummarisesOnlyMatchingDirections()
    {
        var firewall = new StatefulRuleFirewall();
        firewall.Add(Rule("Third party in", AppPath, inbound: true, allow: true, grouping: "Vendor", localPorts: "80"));
        firewall.Add(Rule("Tool out", AppPath, inbound: false, allow: false, grouping: MFWConstants.MainRuleGroup));
        firewall.Add(Rule("Other", OtherPath, inbound: false, allow: true));
        var service = CreateService(firewall);

        var preview = service.PreviewReplacement(AppPath, Directions.Outgoing, "allow");

        Assert.Equal(1, preview.MatchingRuleCount);
        Assert.Equal(1, preview.OutboundRuleCount);
        Assert.Equal(0, preview.InboundRuleCount);
        Assert.False(preview.IncludesThirdPartyRules);
        Assert.Equal("Allow", preview.Action);

        var both = service.PreviewReplacement(AppPath, Directions.Incoming | Directions.Outgoing, "Block");
        Assert.Equal(2, both.MatchingRuleCount);
        Assert.True(both.IncludesThirdPartyRules);
        Assert.Contains("80", both.LocalPorts);
        Assert.Contains("*", both.LocalPorts);
    }

    [Fact]
    public void PreviewDeletion_CountsOwnersAndActions()
    {
        var firewall = new StatefulRuleFirewall();
        firewall.Add(Rule("A", AppPath, inbound: true, allow: true, grouping: "Vendor"));
        firewall.Add(Rule("B", "\"" + AppPath + "\"", inbound: false, allow: false, grouping: MFWConstants.MainRuleGroup));
        var service = CreateService(firewall);

        var preview = service.PreviewDeletion(AppPath);

        Assert.Equal(2, preview.MatchingRuleCount);
        Assert.Equal(1, preview.AllowRuleCount);
        Assert.Equal(1, preview.BlockRuleCount);
        Assert.Equal(1, preview.MinimalFirewallRuleCount);
        Assert.Equal(1, preview.OtherRuleCount);
        Assert.Equal(new[] { "A", "B" }, preview.RuleNames);
        Assert.Equal(2, preview.RuleTypes.Count);
    }

    [Theory]
    [InlineData("")]
    [InlineData("*")]
    [InlineData("@{Microsoft.App}")]
    [InlineData(@"C:\Apps\*.exe")]
    [InlineData("tool.exe")]
    public void InvalidPaths_AreRejected(string path)
    {
        var service = CreateService(new StatefulRuleFirewall());

        Assert.Throws<InvalidOperationException>(() => service.PreviewDeletion(path));
    }

    [Fact]
    public void Preview_RejectsUnknownActionAndEmptyDirections()
    {
        var service = CreateService(new StatefulRuleFirewall());

        Assert.Throws<InvalidOperationException>(() => service.PreviewReplacement(AppPath, Directions.Outgoing, "Maybe"));
        Assert.Throws<InvalidOperationException>(() => service.PreviewReplacement(AppPath, 0, "Allow"));
    }

    [Fact]
    public void Replace_RemovesMatchingRulesAndCreatesOnePerDirection()
    {
        var firewall = new StatefulRuleFirewall();
        firewall.Add(Rule("Old in", AppPath, inbound: true, allow: false));
        firewall.Add(Rule("Old out", AppPath, inbound: false, allow: false));
        firewall.Add(Rule("Other", OtherPath, inbound: false, allow: false));
        var service = CreateService(firewall);

        service.ReplaceApplicationRules(AppPath, Directions.Incoming | Directions.Outgoing, "Allow");

        var rules = firewall.Rules.Where(r => r.ApplicationName == AppPath).ToList();
        Assert.Equal(2, rules.Count);
        Assert.All(rules, r =>
        {
            Assert.True(r.IsAllow);
            Assert.Equal(MFWConstants.MainRuleGroup, r.Grouping);
            Assert.Equal(256, r.Protocol);
        });
        Assert.Contains(firewall.Rules, r => r.Name == "Other");
    }

    [Fact]
    public void Replace_OnlyTouchesTheChosenDirection()
    {
        var firewall = new StatefulRuleFirewall();
        firewall.Add(Rule("Old in", AppPath, inbound: true, allow: false));
        firewall.Add(Rule("Old out", AppPath, inbound: false, allow: false));
        var service = CreateService(firewall);

        service.ReplaceApplicationRules(AppPath, Directions.Outgoing, "Allow");

        Assert.Contains(firewall.Rules, r => r.Name == "Old in");
        Assert.DoesNotContain(firewall.Rules, r => r.Name == "Old out");
        Assert.Contains(firewall.Rules, r => r.Name == "tool - Outbound" && r.IsAllow);
    }

    [Fact]
    public void Replace_GivesNewRulesUniqueNames()
    {
        var firewall = new StatefulRuleFirewall();
        firewall.Add(Rule("tool - Outbound", OtherPath, inbound: false, allow: true));
        var service = CreateService(firewall);

        service.ReplaceApplicationRules(AppPath, Directions.Outgoing, "Block");

        Assert.Contains(firewall.Rules, r => r.Name == "tool - Outbound (2)" && r.ApplicationName == AppPath);
    }

    [Fact]
    public void Replace_MissingExecutable_ChangesNothing()
    {
        var firewall = new StatefulRuleFirewall();
        var original = Rule("Old", AppPath, inbound: false, allow: false);
        firewall.Add(original);
        var service = CreateService(firewall, fileExists: false);

        Assert.Throws<FileNotFoundException>(() =>
            service.ReplaceApplicationRules(AppPath, Directions.Outgoing, "Allow"));

        Assert.Equal(new[] { original }, firewall.Rules);
    }

    [Fact]
    public void Replace_CreationFailure_RestoresOriginals()
    {
        var firewall = new StatefulRuleFirewall();
        var inbound = Rule("Old in", AppPath, inbound: true, allow: false, localPorts: "443", protocol: 6);
        var outbound = Rule("Old out", AppPath, inbound: false, allow: false);
        firewall.Add(inbound);
        firewall.Add(outbound);
        firewall.FailCreateWhenNameStartsWith = "tool - Inbound";
        var service = CreateService(firewall);

        var error = Assert.Throws<InvalidOperationException>(() =>
            service.ReplaceApplicationRules(AppPath, Directions.Incoming | Directions.Outgoing, "Allow"));

        Assert.Contains("restored", error.Message);
        Assert.Equal(2, firewall.Rules.Count);
        Assert.Contains(firewall.Rules, r => r.Name == "Old in" && r.LocalPorts == "443" && r.Protocol == 6);
        Assert.Contains(firewall.Rules, r => r.Name == "Old out");
        Assert.DoesNotContain(firewall.Rules, r => r.Name.StartsWith("tool - ", StringComparison.Ordinal));
    }

    [Fact]
    public void Replace_UnreadableRule_ChangesNothing()
    {
        var firewall = new StatefulRuleFirewall();
        firewall.Add(Rule("Old", AppPath, inbound: false, allow: false));
        firewall.ReportReadFailure = true;
        var service = CreateService(firewall);

        Assert.Throws<InvalidOperationException>(() =>
            service.ReplaceApplicationRules(AppPath, Directions.Outgoing, "Allow"));

        Assert.Single(firewall.Rules);
        Assert.Equal(0, firewall.CreateCalls);
    }

    [Fact]
    public void DeleteAll_RemovesOnlyThatApplication()
    {
        var firewall = new StatefulRuleFirewall();
        firewall.Add(Rule("A", AppPath, inbound: true, allow: true));
        firewall.Add(Rule("B", AppPath, inbound: false, allow: false));
        firewall.Add(Rule("A", OtherPath, inbound: true, allow: true));
        var service = CreateService(firewall);

        service.DeleteAllRulesForApplication(AppPath);

        var remaining = Assert.Single(firewall.Rules);
        Assert.Equal(OtherPath, remaining.ApplicationName);
    }

    [Fact]
    public void TryDeleteExactRule_LeavesRulesWithTheSameNameAlone()
    {
        var firewall = new StatefulRuleFirewall();
        var target = Rule("Shared", AppPath, inbound: false, allow: false);
        var sibling = Rule("Shared", OtherPath, inbound: false, allow: false);
        firewall.Add(target);
        firewall.Add(sibling);
        var service = CreateService(firewall);

        Assert.True(service.TryDeleteExactRule(target, out string error), error);

        Assert.Equal(new[] { sibling }, firewall.Rules);
    }

    [Fact]
    public void TryDeleteExactRule_RefusesIndistinguishableCopies()
    {
        var firewall = new StatefulRuleFirewall();
        var target = Rule("Twin", AppPath, inbound: false, allow: false);
        firewall.Add(target);
        firewall.Add(target);
        var service = CreateService(firewall);

        Assert.False(service.TryDeleteExactRule(target, out string error));

        Assert.Contains("indistinguishable", error);
        Assert.Equal(2, firewall.Rules.Count);
    }

    [Fact]
    public void TryDeleteExactRule_RefusesAStaleRow()
    {
        var firewall = new StatefulRuleFirewall();
        firewall.Add(Rule("Changed", AppPath, inbound: false, allow: true));
        var service = CreateService(firewall);

        Assert.False(service.TryDeleteExactRule(Rule("Changed", AppPath, inbound: false, allow: false), out string error));

        Assert.Contains("Refresh", error);
        Assert.Single(firewall.Rules);
    }

    [Theory]
    [InlineData(0, "All")]
    [InlineData(int.MaxValue, "All")]
    [InlineData(7, "All")]
    [InlineData(2, "Private")]
    [InlineData(5, "Domain, Public")]
    public void ProfilesToDisplayText_NamesProfiles(int profiles, string expected)
    {
        Assert.Equal(expected, ApplicationRuleReplacementService.ProfilesToDisplayText(profiles));
    }

    [Fact]
    public void ToCreationDefinition_RoundTripsSnapshotFields()
    {
        var snapshot = Rule("Restore", AppPath, inbound: true, allow: true, localPorts: "53", protocol: 17) with
        {
            Profiles = 6,
            RemoteAddresses = "LocalSubnet"
        };

        var definition = ApplicationRuleReplacementService.ToCreationDefinition(snapshot);

        Assert.Equal(snapshot, StatefulRuleFirewall.ToSnapshot(definition));
    }

    private static ApplicationRuleReplacementService CreateService(StatefulRuleFirewall firewall, bool fileExists = true) =>
        new(firewall, firewall, firewall, _ => fileExists);

    private static FirewallRuleSnapshot Rule(
        string name,
        string appPath,
        bool inbound,
        bool allow,
        string grouping = "",
        string localPorts = "",
        int protocol = 256) =>
        new(
            name,
            string.Empty,
            true,
            inbound ? 1 : 2,
            allow,
            protocol,
            appPath,
            string.Empty,
            localPorts,
            string.Empty,
            "*",
            "*",
            int.MaxValue,
            grouping,
            "All",
            string.Empty);

    /// <summary>In-memory firewall that serves the three rule backends the service uses.</summary>
    private sealed class StatefulRuleFirewall :
        IFirewallRuleQueryBackend,
        IFirewallRuleLifecycleBackend,
        IFirewallRuleCreationBackend
    {
        public List<FirewallRuleSnapshot> Rules { get; } = [];
        public string? FailCreateWhenNameStartsWith { get; set; }
        public bool ReportReadFailure { get; set; }
        public int CreateCalls { get; private set; }

        public void Add(FirewallRuleSnapshot rule) => Rules.Add(rule);

        public static FirewallRuleSnapshot ToSnapshot(FirewallRuleCreationDefinition definition) =>
            new(
                definition.Name,
                definition.Description,
                definition.Enabled,
                definition.Direction == FirewallRuleCreationDirection.Incoming ? 1 : 2,
                definition.Action == FirewallRuleCreationAction.Allow,
                definition.Protocol,
                definition.ApplicationName,
                definition.ServiceName,
                definition.LocalPorts,
                definition.RemotePorts,
                string.IsNullOrEmpty(definition.LocalAddresses) ? "*" : definition.LocalAddresses,
                string.IsNullOrEmpty(definition.RemoteAddresses) ? "*" : definition.RemoteAddresses,
                FirewallRuleCreationMapper.MapProfileMask(definition.Profiles),
                definition.Grouping,
                definition.InterfaceTypes,
                definition.IcmpTypesAndCodes);

        public FirewallRuleQueryResult<IReadOnlyList<FirewallRuleSnapshot>> GetAllRuleSnapshots() =>
            FirewallRuleQueryResult<IReadOnlyList<FirewallRuleSnapshot>>.Success(
                Rules.ToList(),
                ReportReadFailure ? [new FirewallRuleOperationFailure("broken", new InvalidOperationException("unreadable"))] : null);

        public FirewallRuleCreationResult CreateRule(FirewallRuleCreationDefinition definition)
        {
            CreateCalls++;
            if (FailCreateWhenNameStartsWith != null &&
                definition.Name.StartsWith(FailCreateWhenNameStartsWith, StringComparison.Ordinal))
            {
                return FirewallRuleCreationResult.Failure("simulated creation failure");
            }

            Rules.Add(ToSnapshot(definition));
            return FirewallRuleCreationResult.Success();
        }

        public FirewallRuleLifecycleOperationResult DeleteExactRules(IReadOnlyList<FirewallRuleSnapshot> snapshots)
        {
            var working = Rules.ToList();
            foreach (var snapshot in snapshots)
            {
                if (!working.Remove(snapshot))
                {
                    return FirewallRuleLifecycleOperationResult.Failure("target changed");
                }
            }

            Rules.Clear();
            Rules.AddRange(working);
            return FirewallRuleLifecycleOperationResult.Success();
        }

        public FirewallRuleQueryResult<IReadOnlyList<FirewallRuleSummary>> GetMfwRules() => throw new NotSupportedException();
        public FirewallRuleQueryResult<int> EnableMfwRules() => throw new NotSupportedException();
        public FirewallRuleQueryResult<int> SetGroupEnabled(string groupName, bool isEnabled) => throw new NotSupportedException();
        public FirewallRuleQueryResult<IReadOnlyList<string>> GetRuleNamesByPathAndDirection(string appPath, Directions direction) => throw new NotSupportedException();
        public FirewallRuleLifecycleOperationResult DeleteByPath(IReadOnlyList<string> appPaths) => throw new NotSupportedException();
        public FirewallRuleLifecycleOperationResult DeleteUwp(IReadOnlyList<string> packageFamilyNames) => throw new NotSupportedException();
        public FirewallRuleLifecycleOperationResult DeleteByName(IReadOnlyList<string> ruleNames) => throw new NotSupportedException();
        public FirewallRuleLifecycleOperationResult DeleteByDescription(string description) => throw new NotSupportedException();
        public FirewallRuleLifecycleOperationResult DeleteByGroup(string groupName) => throw new NotSupportedException();
        public FirewallRuleLifecycleOperationResult DeleteAllMfwRules() => throw new NotSupportedException();
        public FirewallRuleLifecycleOperationResult EnableByName(string ruleName) => throw new NotSupportedException();
        public FirewallRuleLifecycleOperationResult DisableByName(string ruleName) => throw new NotSupportedException();
        public FirewallRuleLifecycleOperationResult DeleteConflictingServiceRules(string serviceName, Actions newAction, Directions newDirection) => throw new NotSupportedException();
    }
}
