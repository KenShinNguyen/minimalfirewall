using System.Collections.Generic;
using Xunit;

namespace MinimalFirewall.Tests;

public sealed class AuditFilterTests
{
    [Fact]
    public void FilterChanges_MatchesAnySearchedFieldIgnoringCase()
    {
        var changes = new List<FirewallRuleChange>
        {
            new() { Rule = new AdvancedRuleViewModel { Name = "Rule A", ApplicationName = @"C:\Apps\Alpha.exe" } },
            new() { Rule = new AdvancedRuleViewModel { Name = "Rule B" }, Publisher = "Contoso Ltd" },
            new() { Rule = new AdvancedRuleViewModel { Name = "Rule C", Description = "unrelated" } },
        };

        Assert.Equal(new[] { "Rule A" }, Names(AuditControl.FilterChanges(changes, "alpha")));
        Assert.Equal(new[] { "Rule B" }, Names(AuditControl.FilterChanges(changes, "CONTOSO")));
        Assert.Empty(AuditControl.FilterChanges(changes, "nothing"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void FilterChanges_BlankSearchReturnsEverything(string? searchText)
    {
        var changes = new List<FirewallRuleChange>
        {
            new() { Rule = new AdvancedRuleViewModel { Name = "Rule A" } },
            new() { Rule = new AdvancedRuleViewModel { Name = "Rule B" } },
        };

        Assert.Equal(2, AuditControl.FilterChanges(changes, searchText).Count);
    }

    private static List<string> Names(List<FirewallRuleChange> changes) =>
        changes.ConvertAll(change => change.Name);
}
