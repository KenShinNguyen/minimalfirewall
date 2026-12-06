using System;
using System.IO;
using Xunit;

namespace MinimalFirewall.Tests;

/// <summary>Coverage for small upstream fixes: #178 folder boundary and #196 version-folder suggestion.</summary>
public sealed class UpstreamSmallFixesTests
{
    [Theory]
    [InlineData(@"C:\Tools\a.exe", @"C:\Tools", true)]
    [InlineData(@"C:\Tools\sub\a.exe", @"C:\Tools\", true)]
    [InlineData(@"C:\tools\a.exe", @"C:\TOOLS", true)]
    [InlineData(@"C:\ToolsEvil\a.exe", @"C:\Tools", false)]
    [InlineData(@"C:\Tools", @"C:\Tools", false)]
    [InlineData(@"C:\Tools\a.exe", "", false)]
    [InlineData(null, @"C:\Tools", false)]
    public void IsInFolder_MatchesOnlyOnASeparatorBoundary(string? path, string folder, bool expected)
    {
        Assert.Equal(expected, WildcardRuleService.IsInFolder(path, folder));
    }

    [Fact]
    public void SuggestFolder_SkipsVersionFolders()
    {
        string root = Path.Combine(Path.GetTempPath(), "mfw-suggest", "Vendor", "App");
        string exe = Path.Combine(root, "app-1.0.9015", "app.exe");

        Assert.Equal(root, WildcardRuleService.SuggestFolder(exe));
    }

    [Fact]
    public void SuggestFolder_KeepsAPlainFolder()
    {
        string folder = Path.Combine(Path.GetTempPath(), "mfw-suggest", "Vendor", "App");

        Assert.Equal(folder, WildcardRuleService.SuggestFolder(Path.Combine(folder, "app.exe")));
    }

    [Fact]
    public void SuggestFolder_NeverClimbsIntoABroadSystemFolder()
    {
        string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (string.IsNullOrEmpty(programFiles))
        {
            return;
        }

        string versionFolder = Path.Combine(programFiles, "120.0.6099.71");

        Assert.Equal(versionFolder, WildcardRuleService.SuggestFolder(Path.Combine(versionFolder, "app.exe")));
    }
}
