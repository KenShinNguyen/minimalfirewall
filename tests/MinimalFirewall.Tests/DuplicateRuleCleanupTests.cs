using Xunit;

namespace MinimalFirewall.Tests;

/// <summary>Exact duplicate rule cleanup, ported from upstream #222.</summary>
public sealed class DuplicateRuleCleanupTests
{
    private static FirewallRuleSnapshot Rule(
        string name = "MFW - App - Out",
        string grouping = MFWConstants.MainRuleGroup,
        string remotePorts = "*",
        bool isAllow = true) =>
        new(name, "", true, 2, isAllow, 256, @"C:\Apps\app.exe", "", "*", remotePorts, "*", "*",
            int.MaxValue, grouping, "All", "");

    [Fact]
    public void FindExtraCopies_KeepsOneCopyOfIdenticalRules()
    {
        var first = Rule();
        var extras = DuplicateRuleCleanup.FindExtraCopies([first, Rule(), Rule()]);

        Assert.Equal(2, extras.Count);
    }

    [Fact]
    public void FindExtraCopies_IgnoresRulesThatDiffer()
    {
        var extras = DuplicateRuleCleanup.FindExtraCopies(
        [
            Rule(),
            Rule(remotePorts: "443"),
            Rule(isAllow: false),
            Rule(name: "MFW - Other - Out")
        ]);

        Assert.Empty(extras);
    }

    [Fact]
    public void FindExtraCopies_LeavesNonMfwRulesAlone()
    {
        var extras = DuplicateRuleCleanup.FindExtraCopies(
            [Rule(grouping: "Core Networking"), Rule(grouping: "Core Networking")]);

        Assert.Empty(extras);
    }

    [Fact]
    public void DifferentPackageScopesAreNotDuplicates() =>
        Assert.False(DuplicateRuleCleanup.AreDuplicates(Rule(), Rule() with { LocalAppPackageId = "S-1-15-2-123" }));

    [Fact]
    public void RulesForDifferentAccounts_AreNotDuplicates() =>
        Assert.False(DuplicateRuleCleanup.AreDuplicates(Rule(), Rule() with { LocalUser = "D:(A;;CC;;;S-1-5-21-1-2-3-1001)" }));

    [Fact]
    public void AreDuplicates_IgnoresCaseAndSurroundingSpaces()
    {
        Assert.True(DuplicateRuleCleanup.AreDuplicates(Rule(), Rule(name: " mfw - app - out ")));
    }
}
