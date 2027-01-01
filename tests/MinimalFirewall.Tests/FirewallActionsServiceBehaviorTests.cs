using MinimalFirewall.Tests.Fakes;
using MinimalFirewall.TypedObjects;
using Xunit;

namespace MinimalFirewall.Tests;

public sealed class FirewallActionsServiceBehaviorTests
{
    [Fact]
    public void DeleteAdvancedRules_RemovesMatchingRulesFromInMemoryBackend()
    {
        var backend = new InMemoryFirewallBackend();
        backend.Seed(
            Snapshot("Rule A"),
            Snapshot("Rule B"));

        using var service = CreateService(backend);

        service.DeleteAdvancedRules([Listed(backend.Rules[0])]);

        Assert.Equal(["Rule B"], backend.Rules.Select(rule => rule.Name));
        Assert.Contains("DeleteExact", backend.Operations);
    }

    [Fact]
    public void DeleteAdvancedRules_KeepsAnotherRuleWithTheSameName()
    {
        var backend = new InMemoryFirewallBackend();
        backend.Seed(
            Snapshot("Same name") with { ApplicationName = @"C:\Apps\keep.exe" },
            Snapshot("Same name") with { ApplicationName = @"C:\Apps\delete.exe" });

        using var service = CreateService(backend);

        service.DeleteAdvancedRules([Listed(backend.Rules[1])]);

        Assert.Equal(@"C:\Apps\keep.exe", Assert.Single(backend.Rules).ApplicationName);
    }

    [Fact]
    public void DeleteAdvancedRules_ChangedRule_IsDeletedOnlyWhileItsNameIsUnique()
    {
        var backend = new InMemoryFirewallBackend();
        backend.Seed(Snapshot("Unique"), Snapshot("Same name"), Snapshot("Same name") with { Protocol = 6 });
        var unique = Listed(backend.Rules[0] with { IsEnabled = false });
        var ambiguous = Listed(backend.Rules[1] with { IsEnabled = false });

        using var service = CreateService(backend);

        Assert.Throws<InvalidOperationException>(() => service.DeleteAdvancedRules([unique, ambiguous]));
        Assert.Equal(3, backend.Rules.Count);

        service.DeleteAdvancedRules([unique]);
        Assert.All(backend.Rules, rule => Assert.Equal("Same name", rule.Name));
        Assert.Equal(2, backend.Rules.Count);
    }

    [Fact]
    public void DeleteAdvancedRules_WhenBackendReturnsFailure_PreservesStateAndReportsIt()
    {
        var backend = new InMemoryFirewallBackend { FailMutations = true };
        backend.Seed(Snapshot("Rule A"));

        using var service = CreateService(backend);

        Assert.Throws<InvalidOperationException>(() => service.DeleteAdvancedRules([Listed(backend.Rules[0])]));

        Assert.Equal("Rule A", Assert.Single(backend.Rules).Name);
    }

    [Fact]
    public void DeleteAdvancedRules_WhenBackendThrows_PreservesStateAndPropagatesFailure()
    {
        var backend = new InMemoryFirewallBackend { ThrowOnMutate = true };
        backend.Seed(Snapshot("Rule A"));

        using var service = CreateService(backend);

        var exception = Assert.Throws<InvalidOperationException>(
            () => service.DeleteAdvancedRules([Listed(backend.Rules[0])]));

        Assert.Contains("mutation failure", exception.Message);
        Assert.Equal("Rule A", Assert.Single(backend.Rules).Name);
    }

    [Fact]
    public void SetGroupEnabledState_UpdatesAllRulesInTheTargetGroup()
    {
        const string targetGroup = "Demo Group - MFW";
        var backend = new InMemoryFirewallBackend();
        backend.Seed(
            Snapshot("Rule A", targetGroup, enabled: true),
            Snapshot("Rule B", targetGroup, enabled: true),
            Snapshot("Other Rule", "Other Group - MFW", enabled: true));

        using var service = CreateService(backend);

        service.SetGroupEnabledState(targetGroup, false);

        Assert.All(
            backend.Rules.Where(rule => rule.Grouping == targetGroup),
            rule => Assert.False(rule.IsEnabled));
        Assert.True(Assert.Single(backend.Rules, rule => rule.Name == "Other Rule").IsEnabled);
    }

    [Fact]
    public void CreateAdvancedRule_StoresCreatedRuleInBackendState()
    {
        var backend = new InMemoryFirewallBackend();
        using var service = CreateService(backend);
        var viewModel = new AdvancedRuleViewModel
        {
            Name = "Demo Rule",
            Status = "Block",
            IsEnabled = true,
            Direction = Directions.Outgoing,
            Protocol = 256,
            ApplicationName = string.Empty,
            ServiceName = string.Empty,
            LocalPorts = "*",
            RemotePorts = "*",
            LocalAddresses = "*",
            RemoteAddresses = "*",
            Profiles = "All",
            Description = "Created by behavior test",
            Grouping = "Demo Group - MFW",
            InterfaceTypes = "All",
            IcmpTypesAndCodes = string.Empty
        };

        service.CreateAdvancedRule(viewModel, "All", string.Empty);

        var created = Assert.Single(backend.Rules);
        Assert.Equal("MFW - Demo Rule", created.Name);
        Assert.Equal(Directions.Outgoing, (Directions)created.Direction);
        Assert.False(created.IsAllow);
        Assert.Equal("Demo Group - MFW", created.Grouping);
        Assert.Contains("CreateRule:MFW - Demo Rule", backend.Operations);
    }

    private static FirewallActionsService CreateService(InMemoryFirewallBackend backend)
        => new(
            new UserActivityLogger(),
            null!,
            null!,
            null!,
            null!,
            null!,
            backend,
            backend,
            backend,
            backend,
            backend);

    /// <summary>The rule as the rule list shows it.</summary>
    private static AdvancedRuleViewModel Listed(FirewallRuleSnapshot rule) =>
        FirewallDataService.CreateAdvancedRuleViewModel(rule);

    private static FirewallRuleSnapshot Snapshot(
        string name,
        string grouping = "Demo Group - MFW",
        bool enabled = true)
        => new(
            name,
            "Description",
            enabled,
            (int)Directions.Outgoing,
            false,
            256,
            "*",
            string.Empty,
            "*",
            "*",
            "*",
            "*",
            0x7FFFFFFF,
            grouping,
            "All",
            string.Empty);
}
