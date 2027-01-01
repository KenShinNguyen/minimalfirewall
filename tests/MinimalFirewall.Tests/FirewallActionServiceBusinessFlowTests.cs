using System;
using System.Linq;
using MinimalFirewall.Tests.Fakes;
using MinimalFirewall.TypedObjects;
using Xunit;

namespace MinimalFirewall.Tests;

public sealed class FirewallActionServiceBusinessFlowTests
{
    [Fact]
    public void ApplyApplicationRuleChange_ValidWindowsAppsPath_CreatesOutboundAllowRule()
    {
        var backend = new InMemoryFirewallBackend();
        using var service = CreateService(backend);

        service.ApplyApplicationRuleChange(
            [@"C:\Program Files\WindowsApps\Contoso.App\app.exe"],
            "Allow Outbound");

        var rule = Assert.Single(backend.Rules);
        Assert.True(rule.IsAllow);
        Assert.Equal(Directions.Outgoing, (Directions)rule.Direction);
        Assert.Equal(@"C:\Program Files\WindowsApps\Contoso.App\app.exe", rule.ApplicationName);
        Assert.Contains("CreateRule:", backend.Operations.Single());
    }

    [Fact]
    public void ApplyApplicationRuleChange_BlockAll_CreatesInboundAndOutboundRules()
    {
        var backend = new InMemoryFirewallBackend();
        using var service = CreateService(backend);

        service.ApplyApplicationRuleChange(
            [@"C:\Program Files\WindowsApps\Contoso.App\app.exe"],
            "Block (All)");

        Assert.Equal(2, backend.Rules.Count);
        Assert.All(backend.Rules, rule => Assert.False(rule.IsAllow));
        Assert.Contains(backend.Rules, r => (Directions)r.Direction == Directions.Incoming);
        Assert.Contains(backend.Rules, r => (Directions)r.Direction == Directions.Outgoing);
    }

    [Fact]
    public void ApplyApplicationRuleChange_WhitespacePath_DoesNotCallBackend()
    {
        var backend = new InMemoryFirewallBackend();
        using var service = CreateService(backend);

        service.ApplyApplicationRuleChange(["   "], "Allow Outbound");

        Assert.Empty(backend.Rules);
        Assert.Empty(backend.Operations);
    }

    [Fact]
    public void ApplyApplicationRuleChange_WhenQueryFails_ReportsItAndDoesNotMutateRules()
    {
        var backend = new InMemoryFirewallBackend { ThrowOnQuery = true };
        using var service = CreateService(backend);

        Assert.Throws<InvalidOperationException>(() => service.ApplyApplicationRuleChange(
            [@"C:\Program Files\WindowsApps\Contoso.App\app.exe"],
            "Allow Outbound"));

        Assert.Empty(backend.Rules);
        Assert.Empty(backend.Operations);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void RuleChange_WithAnUnreadableRule_NamesItInsteadOfReturningQuietly(bool forService)
    {
        var backend = new InMemoryFirewallBackend
        {
            SnapshotFailures = [new FirewallRuleOperationFailure("Broken vendor rule", new InvalidOperationException())]
        };
        using var service = CreateService(backend);

        var error = Assert.Throws<InvalidOperationException>(() =>
        {
            if (forService) service.ApplyServiceRuleChange("Dnscache", "Block (Outgoing)");
            else service.ApplyApplicationRuleChange([@"C:\Program Files\WindowsApps\Contoso.App\app.exe"], "Block (Outgoing)");
        });

        Assert.Contains("Broken vendor rule", error.Message);
        Assert.Empty(backend.Operations);
    }

    [Fact]
    public void ApplyApplicationRuleChange_MissingProgram_IsReportedButDoesNotStopTheOthers()
    {
        var backend = new InMemoryFirewallBackend();
        using var service = CreateService(backend);
        string missing = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"), "gone.exe");

        var error = Assert.Throws<InvalidOperationException>(() => service.ApplyApplicationRuleChange(
            [missing, @"C:\Program Files\WindowsApps\Contoso.App\app.exe"], "Block (Outgoing)"));

        Assert.Contains("gone.exe", error.Message);
        Assert.Equal(@"C:\Program Files\WindowsApps\Contoso.App\app.exe", Assert.Single(backend.Rules).ApplicationName);
    }

    [Theory]
    [InlineData("Allow (All)")]
    [InlineData("Block (All)")]
    public void ApplyApplicationRuleChange_RefusesNativePackageRuleBeforeMutation(string action)
    {
        var backend = new InMemoryFirewallBackend();
        const string path = @"C:\Program Files\WindowsApps\Contoso.App\app.exe";
        var old = new FirewallRuleSnapshot("Scoped", "", false, (int)Directions.Outgoing, false, 256,
            path, "", "*", "*", "*", "*", int.MaxValue, MFWConstants.MainRuleGroup, "All", "", "S-1-15-2-1");
        backend.Seed(old);
        using var service = CreateService(backend);

        Assert.Throws<NotSupportedException>(() => service.ApplyApplicationRuleChange([path], action));
        Assert.Equal(old, Assert.Single(backend.Rules));
        Assert.Empty(backend.Operations);
    }

    [Fact]
    public void CreateAdvancedRule_RefusesOrdinaryAllowThatWouldDeletePackageRule()
    {
        var backend = new InMemoryFirewallBackend();
        const string path = @"C:\Program Files\WindowsApps\Contoso.App\app.exe";
        var old = new FirewallRuleSnapshot("Scoped", "", false, (int)Directions.Outgoing, false, 256,
            path, "", "*", "*", "*", "*", int.MaxValue, MFWConstants.MainRuleGroup, "All", "", "S-1-15-2-1");
        backend.Seed(old);
        using var service = CreateService(backend);
        Assert.Throws<NotSupportedException>(() => service.CreateAdvancedRule(new AdvancedRuleViewModel
        {
            Name = "New allow", Status = "Allow", ApplicationName = path, Direction = Directions.Outgoing, Protocol = 256
        }, "All", ""));
        Assert.Equal(old, Assert.Single(backend.Rules));
        Assert.Empty(backend.Operations);
    }

    [Fact]
    public void DeleteAdvancedRules_WhenRuleExists_RemovesViaBackend()
    {
        var backend = new InMemoryFirewallBackend();
        backend.Seed(new FirewallRuleSnapshot(
            "Rule A", "Description", true, (int)Directions.Outgoing, false, 256,
            @"C:\app.exe", "", "*", "*", "*", "*", 0x7FFFFFFF, "Demo Group - MFW", "All", ""));

        using var service = CreateService(backend);

        service.DeleteAdvancedRules(["Rule A"]);

        Assert.Empty(backend.Rules);
        Assert.Contains("DeleteByName", backend.Operations);
    }

    [Fact]
    public void DeleteAdvancedRules_WhenRuleMissing_CompletesWithoutThrowing()
    {
        var backend = new InMemoryFirewallBackend();
        using var service = CreateService(backend);

        service.DeleteAdvancedRules(["Missing"]);

        Assert.Empty(backend.Rules);
        Assert.Contains("DeleteByName", backend.Operations);
    }

    [Fact]
    public void CreateAdvancedRule_ValidModel_StoresAllowRule()
    {
        var backend = new InMemoryFirewallBackend();
        using var service = CreateService(backend);

        service.CreateAdvancedRule(
            new AdvancedRuleViewModel
            {
                Name = "Allow Client",
                Status = "Allow",
                IsEnabled = true,
                Direction = Directions.Outgoing,
                Protocol = 6,
                ApplicationName = @"C:\Program Files\WindowsApps\Contoso.App\client.exe",
                Profiles = "All",
                LocalPorts = "*",
                RemotePorts = "*",
                LocalAddresses = "*",
                RemoteAddresses = "*",
                Grouping = "Demo Group - MFW"
            },
            "All",
            string.Empty);

        var rule = Assert.Single(backend.Rules);
        Assert.True(rule.IsAllow);
        Assert.Equal(6, rule.Protocol);
    }

    private static FirewallRuleSnapshot EditableRule() =>
        new("MFW - ordinary", "ordinary", true, (int)Directions.Outgoing, false, 256,
            "", "", "*", "*", "*", "*", int.MaxValue, MFWConstants.MainRuleGroup, "All", "");

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AdvancedEditRefusesSharedNameWithProtectedRuleBeforeMutation(bool temporary)
    {
        var backend = new InMemoryFirewallBackend();
        var original = EditableRule();
        var protectedRule = temporary
            ? original with { Description = "Minimal Firewall temporary allowance: test" }
            : original with { LocalAppPackageId = "S-1-15-2-123" };
        backend.Seed(original, protectedRule);
        using var service = CreateService(backend);
        var previous = FirewallDataService.CreateAdvancedRuleViewModel(original);
        var updated = FirewallDataService.CreateAdvancedRuleViewModel(original);
        updated.Description = "edited";

        Assert.Throws<InvalidOperationException>(() => service.ReplaceAdvancedRules([previous], updated));
        Assert.Equal(new[] { original, protectedRule }, backend.Rules);
        Assert.Empty(backend.Operations);
    }

    [Fact]
    public void AdvancedEditRefusesIncompleteInventoryBeforeMutation()
    {
        var backend = new InMemoryFirewallBackend
        {
            SnapshotFailures = [new FirewallRuleOperationFailure("unreadable rule", new InvalidOperationException())]
        };
        var original = EditableRule();
        backend.Seed(original);
        using var service = CreateService(backend);
        var previous = FirewallDataService.CreateAdvancedRuleViewModel(original);
        var updated = FirewallDataService.CreateAdvancedRuleViewModel(original);
        updated.Description = "edited";

        Assert.Throws<InvalidOperationException>(() => service.ReplaceAdvancedRules([previous], updated));
        Assert.Equal(original, Assert.Single(backend.Rules));
        Assert.Empty(backend.Operations);
    }

    [Fact]
    public void AdvancedEditRefusesUnsupportedReplacementBeforeMutation()
    {
        var backend = new InMemoryFirewallBackend();
        var original = EditableRule();
        backend.Seed(original);
        using var service = CreateService(backend);
        var previous = FirewallDataService.CreateAdvancedRuleViewModel(original);
        var updated = FirewallDataService.CreateAdvancedRuleViewModel(original);
        updated.LocalAppPackageId = "S-1-15-2-123";

        Assert.Throws<NotSupportedException>(() => service.ReplaceAdvancedRules([previous], updated));
        Assert.Equal(original, Assert.Single(backend.Rules));
        Assert.Empty(backend.Operations);
    }

    [Fact]
    public void AdvancedEditOrdinaryUniqueRuleUsesExactDeletion()
    {
        var backend = new InMemoryFirewallBackend();
        var original = EditableRule();
        backend.Seed(original);
        using var service = CreateService(backend);
        var previous = FirewallDataService.CreateAdvancedRuleViewModel(original);
        var updated = FirewallDataService.CreateAdvancedRuleViewModel(original);
        updated.Description = "edited";

        service.ReplaceAdvancedRules([previous], updated);
        Assert.Equal("edited", Assert.Single(backend.Rules).Description);
        Assert.Contains("DeleteExact", backend.Operations);
        Assert.DoesNotContain("DeleteByName", backend.Operations);
    }

    [Fact]
    public void AdvancedEdit_WhenTheNewRuleCannotBeCreated_KeepsTheOriginal()
    {
        var original = EditableRule();
        var backend = new InMemoryFirewallBackend { FailImportName = original.Name };
        backend.Seed(original);
        using var service = CreateService(backend);
        var updated = FirewallDataService.CreateAdvancedRuleViewModel(original);
        updated.RemoteAddresses = "203.0.113.9";

        var error = Assert.Throws<InvalidOperationException>(() =>
            service.ReplaceAdvancedRules([FirewallDataService.CreateAdvancedRuleViewModel(original)], updated));

        Assert.Contains("original rules were kept", error.Message);
        Assert.Equal(original, Assert.Single(backend.Rules));
        Assert.DoesNotContain("DeleteExact", backend.Operations);
    }

    [Fact]
    public void AdvancedEdit_WhenTheSecondDirectionFails_RemovesTheFirstAndKeepsTheOriginal()
    {
        var original = EditableRule();
        var backend = new InMemoryFirewallBackend { FailImportName = original.Name + " - Outgoing" };
        backend.Seed(original);
        using var service = CreateService(backend);
        var updated = FirewallDataService.CreateAdvancedRuleViewModel(original);
        updated.Direction = Directions.Incoming | Directions.Outgoing;

        Assert.Throws<InvalidOperationException>(() =>
            service.ReplaceAdvancedRules([FirewallDataService.CreateAdvancedRuleViewModel(original)], updated));

        Assert.Equal(original, Assert.Single(backend.Rules));
    }

    [Fact]
    public void AdvancedEdit_WhenTheOldRuleIsGoneButRemovalFails_KeepsTheNewRule()
    {
        var original = EditableRule();
        var backend = new InMemoryFirewallBackend { PartialExactDeletion = true };
        backend.Seed(original);
        using var service = CreateService(backend);
        var updated = FirewallDataService.CreateAdvancedRuleViewModel(original);
        updated.Description = "edited";

        var error = Assert.Throws<InvalidOperationException>(() =>
            service.ReplaceAdvancedRules([FirewallDataService.CreateAdvancedRuleViewModel(original)], updated));

        Assert.Contains("new rules were kept", error.Message);
        Assert.Equal("edited", Assert.Single(backend.Rules).Description);
    }

    [Fact]
    public void AdvancedEdit_ToAllow_AlsoRemovesTheGeneralBlockOfThatProgram()
    {
        const string path = @"C:\Program Files\WindowsApps\Contoso.App\app.exe";
        var original = EditableRule() with { ApplicationName = path, Protocol = 6 };
        var generalBlock = EditableRule() with { Name = "MFW - app", ApplicationName = path };
        var otherProgram = generalBlock with { Name = "MFW - other", ApplicationName = @"C:\other.exe" };
        var backend = new InMemoryFirewallBackend();
        backend.Seed(original, generalBlock, otherProgram);
        using var service = CreateService(backend);
        var updated = FirewallDataService.CreateAdvancedRuleViewModel(original);
        updated.Status = "Allow";

        service.ReplaceAdvancedRules([FirewallDataService.CreateAdvancedRuleViewModel(original)], updated);

        Assert.Equal(2, backend.Rules.Count);
        Assert.Contains(otherProgram, backend.Rules);
        Assert.Contains(backend.Rules, rule => rule.Name == original.Name && rule.IsAllow);
    }

    private static FirewallActionsService CreateService(InMemoryFirewallBackend backend)
        => new(
            new UserActivityLogger(),
            null!,
            null!,
            null!,
            new WildcardRuleService(Path.Combine(Path.GetTempPath(), $"mfw-wild-{Guid.NewGuid():N}.json")),
            new FirewallDataService(
                new WildcardRuleService(Path.Combine(Path.GetTempPath(), $"mfw-data-wild-{Guid.NewGuid():N}.json")),
                null!,
                null!,
                backend),
            backend,
            backend,
            backend,
            backend,
            backend);
}
