using MinimalFirewall.Tests.Fakes;
using MinimalFirewall.TypedObjects;
using Xunit;

namespace MinimalFirewall.Tests;

public sealed class TemporaryRuleRecoveryTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "mfw-temp-" + Guid.NewGuid().ToString("N"));

    public TemporaryRuleRecoveryTests() => Directory.CreateDirectory(_directory);

    public void Dispose()
    {
        try
        {
            Directory.Delete(_directory, recursive: true);
        }
        catch (IOException)
        {
        }
    }

    [Fact]
    public void Startup_RemovesTemporaryRulesWithoutARecord()
    {
        var backend = new InMemoryFirewallBackend();
        const string orphan = "MFW - Temp Allow - app - Outbound - 1111";
        const string tracked = "MFW - Temp Allow - app - Outbound - 2222";
        const string regular = "Allow app - MFW";
        backend.Seed(Rule(orphan), Rule(tracked), Rule(regular));

        using var service = CreateService(backend);
        var store = new TemporaryRuleManager(Path.Combine(_directory, "temporary_rules.json"));
        Assert.True(store.Add(tracked, DateTime.UtcNow.AddHours(1)));
        service.TemporaryRuleStore = store;

        service.CleanupTemporaryRulesOnStartup();

        var names = backend.Rules.Select(rule => rule.Name).ToList();
        Assert.DoesNotContain(orphan, names);
        Assert.Contains(tracked, names);
        Assert.Contains(regular, names);
    }

    [Fact]
    public void Startup_WithUnreadableRecords_RemovesEveryTemporaryRule()
    {
        // A corrupt tracking file loads as empty: every temporary rule is then an orphan.
        string path = Path.Combine(_directory, "temporary_rules.json");
        File.WriteAllText(path, "{ corrupt");
        var backend = new InMemoryFirewallBackend();
        backend.Seed(Rule("MFW - Temp Allow - a - Outbound - 1"), Rule("MFW - Temp Allow - b - Inbound - 2"));

        using var service = CreateService(backend);
        service.TemporaryRuleStore = new TemporaryRuleManager(path);

        service.CleanupTemporaryRulesOnStartup();

        Assert.Empty(backend.Rules);
    }

    [Fact]
    public void Add_WhenTheRecordCannotBeSaved_ReportsFailureAndForgetsTheRule()
    {
        var store = UnwritableStore();

        Assert.False(store.Add("MFW - Temp Allow - x", DateTime.UtcNow.AddMinutes(5)));
        Assert.False(store.IsTracked("MFW - Temp Allow - x"));
    }

    [Fact]
    public void Track_WhenTheRecordCannotBeSaved_RemovesTheNewRule()
    {
        const string name = "MFW - Temp Allow - app - Outbound - 3333";
        var backend = new InMemoryFirewallBackend();
        backend.Seed(Rule(name));
        using var service = CreateService(backend);
        service.TemporaryRuleStore = UnwritableStore();

        Assert.False(service.TrackTemporaryRuleOrRollBack(name, DateTime.UtcNow.AddMinutes(5), TimeSpan.FromMinutes(5)));

        Assert.Empty(backend.Rules);
    }

    [Fact]
    public void Track_WhenTheRecordIsSaved_KeepsTheRule()
    {
        const string name = "MFW - Temp Allow - app - Outbound - 4444";
        var backend = new InMemoryFirewallBackend();
        backend.Seed(Rule(name));
        using var service = CreateService(backend);
        service.TemporaryRuleStore = new TemporaryRuleManager(Path.Combine(_directory, "temporary_rules.json"));

        Assert.True(service.TrackTemporaryRuleOrRollBack(name, DateTime.UtcNow.AddHours(1), TimeSpan.FromHours(1)));

        Assert.Single(backend.Rules);
        Assert.True(service.TemporaryRuleStore.IsTracked(name));
    }

    [Fact]
    public async Task Expiry_WhenWindowsRefusesTheDeletion_TriesAgain()
    {
        const string name = "MFW - Temp Allow - app - Outbound - 5555";
        var backend = new InMemoryFirewallBackend { FailMutations = true };
        backend.Seed(Rule(name));
        using var service = CreateService(backend);
        service.TemporaryRuleStore = new TemporaryRuleManager(Path.Combine(_directory, "temporary_rules.json"));
        service.TemporaryRuleRetryDelay = TimeSpan.FromMilliseconds(200);

        Assert.True(service.TrackTemporaryRuleOrRollBack(name, DateTime.UtcNow, TimeSpan.Zero));
        await Task.Delay(100, TestContext.Current.CancellationToken);
        Assert.Single(backend.Rules);
        Assert.True(service.TemporaryRuleStore.IsTracked(name));

        backend.FailMutations = false;
        await WaitUntilAsync(() => !service.TemporaryRuleStore.IsTracked(name));

        Assert.Empty(backend.Rules);
    }

    [Fact]
    public async Task Startup_WhenAnExpiredRuleCannotBeDeleted_TriesAgain()
    {
        const string name = "MFW - Temp Allow - app - Outbound - 6666";
        var backend = new InMemoryFirewallBackend { FailMutations = true };
        backend.Seed(Rule(name));
        using var service = CreateService(backend);
        service.TemporaryRuleStore = new TemporaryRuleManager(Path.Combine(_directory, "temporary_rules.json"));
        service.TemporaryRuleStore.Add(name, DateTime.UtcNow.AddMinutes(-1));
        service.TemporaryRuleRetryDelay = TimeSpan.FromMilliseconds(200);

        service.CleanupTemporaryRulesOnStartup();
        Assert.Single(backend.Rules);
        backend.FailMutations = false;
        await WaitUntilAsync(() => !service.TemporaryRuleStore.IsTracked(name));

        Assert.Empty(backend.Rules);
    }

    private static async Task WaitUntilAsync(Func<bool> condition)
    {
        for (int i = 0; i < 200 && !condition(); i++)
        {
            await Task.Delay(50, TestContext.Current.CancellationToken);
        }

        Assert.True(condition());
    }

    private TemporaryRuleManager UnwritableStore()
    {
        // The parent "directory" is a file, so the record can never be written.
        string blocker = Path.Combine(_directory, "blocker");
        File.WriteAllText(blocker, "x");
        return new TemporaryRuleManager(Path.Combine(blocker, "temporary_rules.json"));
    }

    private static FirewallRuleSnapshot Rule(string name) =>
        new(name, "Temporarily allowed by Minimal Firewall.", true, (int)Directions.Outgoing, true, 256,
            @"C:\app.exe", "", "*", "*", "*", "*", 0x7FFFFFFF, "Minimal Firewall", "All", "");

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
