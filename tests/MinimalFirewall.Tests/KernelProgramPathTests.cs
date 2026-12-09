using MinimalFirewall.Tests.Fakes;
using MinimalFirewall.TypedObjects;
using Xunit;

namespace MinimalFirewall.Tests;

public sealed class KernelProgramPathTests
{
    [Theory]
    [InlineData("System")]
    [InlineData("system")]
    [InlineData(" System ")]
    public void NormalizePath_KeepsTheKernelName(string path)
    {
        // Used to become "<exe folder>\System", e.g. "C:\Program Files\MinimalFirewall\System".
        Assert.Equal("System", PathResolver.NormalizePath(path));
    }

    [Fact]
    public void ExportedKernelRule_StaysTheKernel()
    {
        Assert.Equal("System", PathResolver.ConvertToEnvironmentPath(PathResolver.NormalizePath("System")));
    }

    [Theory]
    [InlineData(@"%ProgramFiles%\MinimalFirewall\System")]
    [InlineData(@"C:\Users\me\Downloads\System")]
    public void ImportOfBrokenKernelPathFromOlderExports_RestoresTheKernel(string exported)
    {
        Assert.Equal("System", PathResolver.ConvertFromEnvironmentPath(exported));
    }

    [Fact]
    public void ImportOfARealPath_IsUnchanged()
    {
        string svchost = Path.Combine(Environment.SystemDirectory, "svchost.exe");

        Assert.Equal(svchost, PathResolver.ConvertFromEnvironmentPath(@"%SystemRoot%\System32\svchost.exe"), ignoreCase: true);
    }

    [Fact]
    public async Task OrphanCleanup_KeepsKernelAndLockdownSystemRules()
    {
        var backend = new InMemoryFirewallBackend();
        backend.Seed(
            Rule(FirewallActionsService.KernelRuleName, "System"),
            Rule("MFW - Kernel helper", "System"),
            Rule("Minimal Firewall System - Some future rule", @"C:\gone\tool.exe"),
            Rule("MFW - Gone app", @"C:\definitely\missing\app.exe"));
        using var service = CreateService(backend);

        var deleted = await service.CleanUpOrphanedRulesAsync(TestContext.Current.CancellationToken);

        Assert.Equal(new[] { "MFW - Gone app" }, deleted);
        Assert.Contains(backend.Rules, rule => rule.Name == FirewallActionsService.KernelRuleName);
        Assert.Contains(backend.Rules, rule => rule.Name == "MFW - Kernel helper");
    }

    private static FirewallRuleSnapshot Rule(string name, string program) =>
        new(name, "", true, (int)Directions.Outgoing, true, 256, program, "", "*", "*", "*", "*",
            0x7FFFFFFF, MFWConstants.MainRuleGroup, "All", "");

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
