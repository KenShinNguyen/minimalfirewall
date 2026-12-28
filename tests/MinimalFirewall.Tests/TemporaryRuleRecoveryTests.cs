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
        const string orphan = "MFW - Temp Allow - app - Outgoing - 11111111-1111-4111-8111-111111111111";
        const string tracked = "MFW - Temp Allow - app - Outgoing - 22222222-2222-4222-8222-222222222222";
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
        backend.Seed(Rule("MFW - Temp Allow - app - Outgoing - 11111111-1111-4111-8111-111111111111"),
            Rule("MFW - Temp Allow - app - Incoming - 22222222-2222-4222-8222-222222222222") with { Direction = (int)Directions.Incoming });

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
        using var service = CreateService(backend);
        service.TemporaryRuleStore = UnwritableStore();

        Assert.Throws<InvalidOperationException>(() => service.GrantTemporaryRules(TimeSpan.FromMinutes(5),
            [(name, (actual, marker) => backend.Seed(Rule(actual) with { Description = marker }))]));

        Assert.Empty(backend.Rules);
    }

    [Fact]
    public void Track_WhenTheRecordIsSaved_KeepsTheRule()
    {
        const string name = "MFW - Temp Allow - app - Outbound - 4444";
        var backend = new InMemoryFirewallBackend();
        using var service = CreateService(backend);
        service.TemporaryRuleStore = new TemporaryRuleManager(Path.Combine(_directory, "temporary_rules.json"));

        service.GrantTemporaryRules(TimeSpan.FromHours(1), [(name, (actual, marker) => backend.Seed(Rule(actual) with { Description = marker }))]);

        string actualName = Assert.Single(backend.Rules).Name;
        Assert.True(service.TemporaryRuleStore.IsTracked(actualName));
    }

    [Fact]
    public async Task Expiry_WhenWindowsRefusesTheDeletion_TriesAgain()
    {
        const string name = "MFW - Temp Allow - app - Outbound - 5555";
        var backend = new InMemoryFirewallBackend { FailExactDeletion = true };
        using var service = CreateService(backend);
        service.TemporaryRuleStore = new TemporaryRuleManager(Path.Combine(_directory, "temporary_rules.json"));
        service.TemporaryRuleRetryDelay = TimeSpan.FromMilliseconds(200);

        service.GrantTemporaryRules(TimeSpan.FromMilliseconds(150), [(name, (actual, marker) => backend.Seed(Rule(actual) with { Description = marker }))]);
        await WaitUntilAsync(() => backend.Operations.Contains("DeleteExact"));
        string actualName = Assert.Single(backend.Rules).Name;
        Assert.True(service.TemporaryRuleStore.IsTracked(actualName));

        backend.FailExactDeletion = false;
        await WaitUntilAsync(() => !service.TemporaryRuleStore.IsTracked(actualName));

        Assert.Empty(backend.Rules);
    }

    [Fact]
    public async Task Startup_WhenAnExpiredRuleCannotBeDeleted_TriesAgain()
    {
        const string name = "MFW - Temp Allow - app - Outgoing - 66666666-6666-4666-8666-666666666666";
        var backend = new InMemoryFirewallBackend { FailExactDeletion = true };
        backend.Seed(Rule(name));
        using var service = CreateService(backend);
        service.TemporaryRuleStore = new TemporaryRuleManager(Path.Combine(_directory, "temporary_rules.json"));
        service.TemporaryRuleStore.Add(name, DateTime.UtcNow.AddMinutes(-1));
        service.TemporaryRuleRetryDelay = TimeSpan.FromMilliseconds(200);

        service.CleanupTemporaryRulesOnStartup();
        Assert.Single(backend.Rules);
        backend.FailExactDeletion = false;
        await WaitUntilAsync(() => !service.TemporaryRuleStore.IsTracked(name));

        Assert.Empty(backend.Rules);
    }

    [Fact]
    public void Startup_DoesNotDeleteUnrelatedRulesWithTheSameDisplayNameOrFromAStaleRecord()
    {
        const string shared = "MFW - Temp Allow - app - Outgoing - 55555555-5555-4555-8555-555555555555";
        var backend = new InMemoryFirewallBackend();
        var blocked = Rule(shared) with { IsAllow = false };
        var foreign = Rule(shared) with { Grouping = "Unrelated application" };
        var normal = Rule("Corporate policy");
        var nativePackage = Rule(shared) with { LocalAppPackageId = "S-1-15-2-1" };
        var prefixOnly = Rule("MFW - Temp Allow - app - Outgoing - not-a-guid");
        backend.Seed(Rule(shared), blocked, foreign, normal, nativePackage, prefixOnly);
        using var service = CreateService(backend);
        service.TemporaryRuleStore = new TemporaryRuleManager(Path.Combine(_directory, "store.json"));
        service.TemporaryRuleStore.Add(normal.Name, DateTime.UtcNow.AddHours(-1));

        service.CleanupTemporaryRulesOnStartup();

        Assert.Equal(new[] { blocked, foreign, normal, nativePackage, prefixOnly }, backend.Rules);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AllowAllReplacement_WhenOldGrantCannotBeRemovedOrVerified_DoesNotArmOrCreate(bool readbackFailure)
    {
        Guid grantId = Guid.NewGuid();
        var previous = Rule(TemporaryGrantExpiryDefinition.AllowAllRulePrefix + "Outbound" +
            TemporaryGrantExpiryDefinition.NameSuffix(grantId)) with
        {
            Grouping = MFWConstants.MainRuleGroup,
            Description = TemporaryGrantExpiryDefinition.Marker(grantId)
        };
        var backend = new InMemoryFirewallBackend
        {
            FailExactDeletion = !readbackFailure,
            FailReadAfterDeletion = readbackFailure
        };
        backend.Seed(previous);
        using var service = CreateService(backend);
        service.TemporaryRuleStore = new TemporaryRuleManager(Path.Combine(_directory, "allowall.json"));
        Assert.True(service.TemporaryRuleStore.Add(previous.Name, DateTime.UtcNow.AddMinutes(5)));
        int armed = 0;
        service.ArmTemporaryExpiry = (_, _, write) => { armed++; write(); };

        Assert.False(service.CreateTemporaryAllowAllOutbound(TimeSpan.FromMinutes(5)));
        Assert.Equal(0, armed);
        Assert.DoesNotContain(backend.Operations, operation => operation.StartsWith("CreateRule:", StringComparison.Ordinal));
        Assert.True(service.TemporaryRuleStore.IsTracked(previous.Name));
        if (!readbackFailure) Assert.Contains(previous, backend.Rules);
    }

    [Fact]
    public void AllowAllReplacement_WhenInventoryIsIncomplete_RefusesToArm()
    {
        var backend = new InMemoryFirewallBackend
        {
            SnapshotFailures = [new FirewallRuleOperationFailure("unknown", new InvalidOperationException("Unreadable rule"))]
        };
        using var service = CreateService(backend);
        service.TemporaryRuleStore = new TemporaryRuleManager(Path.Combine(_directory, "allowall.json"));
        int armed = 0;
        service.ArmTemporaryExpiry = (_, _, write) => { armed++; write(); };

        Assert.False(service.CreateTemporaryAllowAllOutbound(TimeSpan.FromMinutes(5)));
        Assert.Equal(0, armed);
        Assert.Empty(backend.Operations);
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
            @"C:\app.exe", "", "*", "*", "*", "*", 0x7FFFFFFF, MFWConstants.MainRuleGroup, "All", "");

    private static FirewallActionsService CreateService(InMemoryFirewallBackend backend)
        => new QuietFirewallActionsService(backend) { ArmTemporaryExpiry = (_, _, write) => write() };

    private sealed class QuietFirewallActionsService(InMemoryFirewallBackend backend)
        : FirewallActionsService(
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
            backend)
    {
        protected override void ShowAllowAllMessage(string text) { }
    }
}
