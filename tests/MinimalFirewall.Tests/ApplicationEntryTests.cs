using System;
using System.Linq;
using Xunit;

namespace MinimalFirewall.Tests;

/// <summary>Coverage for the Applications tab model, ported from upstream #177/#214.</summary>
public sealed class ApplicationEntryTests
{
    private const string Tool = @"C:\Apps\tool.exe";

    [Fact]
    public void Build_GroupsRulesAndAttemptsByExecutable_AndSkipsGlobalOrPackageRules()
    {
        var rules = new[]
        {
            Rule("a", Tool, allow: true),
            Rule("b", "\"C:\\APPS\\TOOL.EXE\"", allow: false),
            Rule("global", string.Empty, allow: true),
            Rule("wild", @"C:\Apps\*", allow: true),
            Rule("relative", "tool.exe", allow: true)
        };
        var attempts = new[]
        {
            new PendingConnectionViewModel { AppPath = Tool, ObservedAt = new DateTime(2026, 1, 1) },
            new PendingConnectionViewModel { AppPath = @"C:\Apps\other.exe", ObservedAt = new DateTime(2026, 1, 2) },
            new PendingConnectionViewModel { AppPath = "System" }
        };

        var entries = ApplicationEntry.Build(rules, attempts);

        Assert.Equal(new[] { "other.exe", "tool.exe" }, entries.Select(e => e.Name));
        var tool = entries.Single(e => e.Name == "tool.exe");
        Assert.Equal(2, tool.Rules.Count);
        Assert.Single(tool.Attempts);
        Assert.Equal("Mixed (2 rules)", tool.RuleSummary);
        Assert.Equal(new DateTime(2026, 1, 1), tool.LatestAttempt);
        Assert.Equal("No explicit executable rules", entries.Single(e => e.Name == "other.exe").RuleSummary);
    }

    [Theory]
    [InlineData("", 0, true)]
    [InlineData("TOOL", 0, true)]
    [InlineData("apps", 0, true)]
    [InlineData("nothing", 0, false)]
    [InlineData("", 1, false)]
    [InlineData("", 2, true)]
    [InlineData("", 3, false)]
    public void Matches_AppliesSearchAndFilter(string search, int filter, bool expected)
    {
        var entry = ApplicationEntry.Build([Rule("a", Tool, allow: true)], []).Single();

        Assert.Equal(expected, entry.Matches(search, filter));
    }

    [Fact]
    public void RuleRow_DescribesSnapshot()
    {
        var row = new ApplicationRuleRow(Rule("a", Tool, allow: false) with { Direction = 1, Protocol = 6, Profiles = 4 });

        Assert.Equal("Block", row.Status);
        Assert.Equal("Inbound", row.Direction);
        Assert.Equal("TCP", row.ProtocolName);
        Assert.Equal("Public", row.Profiles);
    }

    [Theory]
    [InlineData("Bing", "https://www.bing.com/search?q=")]
    [InlineData("DuckDuckGo", "https://duckduckgo.com/?q=")]
    [InlineData("Google", "https://www.google.com/search?q=")]
    [InlineData(null, "https://www.google.com/search?q=")]
    public void BuildSearchUrl_UsesEngineAndQuotesFileName(string? engine, string prefix)
    {
        string url = ApplicationWebLookup.BuildSearchUrl(Tool, engine, "Contoso");

        Assert.StartsWith(prefix, url, StringComparison.Ordinal);
        string query = Uri.UnescapeDataString(url[prefix.Length..]);
        Assert.StartsWith("\"tool.exe\" Contoso", query, StringComparison.Ordinal);
        Assert.DoesNotContain("Apps", query, StringComparison.Ordinal);
    }

    [Fact]
    public void BuildVirusTotalUrl_SendsOnlyTheHash()
    {
        Assert.Equal(
            "https://www.virustotal.com/gui/file/abcdef",
            ApplicationWebLookup.BuildVirusTotalUrl(" ABCDEF "));
    }

    private static FirewallRuleSnapshot Rule(string name, string appPath, bool allow) =>
        new(name, string.Empty, true, 2, allow, 256, appPath, string.Empty, string.Empty, string.Empty,
            "*", "*", int.MaxValue, string.Empty, "All", string.Empty);
}
