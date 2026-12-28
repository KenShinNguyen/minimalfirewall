using MinimalFirewall.Tests.Fakes;
using MinimalFirewall.TypedObjects;
using Xunit;

namespace MinimalFirewall.Tests;

public sealed class WildcardApplyTests
{
    private const string AppPath = @"C:\Apps\demo.exe";

    [Theory]
    [InlineData("Block (inbound)", 6)]
    [InlineData("Allow (all)", 6)]
    [InlineData("Block (inbound)", 256)]
    [InlineData("Allow (all)", 256)]
    public void ApplyWildcardMatch_UsesValidatedDirectionsAcrossProtocols(string label, int protocol)
    {
        using var scope = new Scope();
        var rule = Rule();
        rule.Action = label;
        rule.Protocol = protocol;
        scope.Actions.ApplyWildcardMatch(AppPath, "", rule);
        var expected = label.StartsWith("Block", StringComparison.Ordinal)
            ? new[] { Directions.Incoming }
            : new[] { Directions.Incoming, Directions.Outgoing };
        Assert.Equal(expected, scope.Backend.Rules.Select(r => (Directions)r.Direction).Distinct().OrderBy(d => d).ToArray());
    }

    [Fact]
    public void InvalidWildcardAction_DoesNotCommitOrCreateRules()
    {
        using var scope = new Scope();
        var rule = Rule();
        rule.Action = "Block (unknown)";
        Assert.Throws<ArgumentException>(() => scope.Wildcards.AddRule(rule));
        Assert.Throws<ArgumentException>(() => scope.Actions.ApplyWildcardMatch(AppPath, "", rule));
        Assert.False(File.Exists(scope.ConfigPath));
        Assert.Empty(scope.Backend.Rules);
    }

    [Fact]
    public void GetWildcardDescription_HasNoCharacterWindowsFirewallRejects()
    {
        string description = FirewallActionsService.GetWildcardDescription(Rule());

        Assert.StartsWith(MFWConstants.WildcardDescriptionPrefix, description);
        Assert.DoesNotContain('|', description);
    }

    [Fact]
    public void GetWildcardDescription_IsStableAcrossCaseAndDiffersPerDefinition()
    {
        var other = Rule();
        other.RemotePorts = "80";
        var upper = Rule();
        upper.ExeName = "DEMO.EXE";

        Assert.Equal(FirewallActionsService.GetWildcardDescription(Rule()), FirewallActionsService.GetWildcardDescription(upper));
        Assert.NotEqual(FirewallActionsService.GetWildcardDescription(Rule()), FirewallActionsService.GetWildcardDescription(other));
    }

    [Fact]
    public async Task ApplyWildcardMatch_CreatesOnlyARuleWithTheWildcardLimits()
    {
        using var scope = new Scope();

        Assert.True(await scope.Tasks.ApplyWildcardMatchAsync(new ApplyWildcardMatchPayload { AppPath = AppPath, Rule = Rule() }));

        var created = Assert.Single(scope.Backend.Rules);
        Assert.Equal("443", created.RemotePorts);
        Assert.Equal(6, created.Protocol);
        Assert.Equal((int)Directions.Outgoing, created.Direction);
        Assert.Equal(FirewallActionsService.GetWildcardDescription(Rule()), created.Description);
    }

    [Fact]
    public async Task Listener_WhenTheRuleIsCreated_SuppressesThePopup()
    {
        using var scope = new Scope();

        Assert.True(await scope.Listener.TryApplyWildcardMatchAsync(AppPath, "", Rule()));
        Assert.True(scope.Listener.IsSnoozed(AppPath));
    }

    [Fact]
    public async Task Listener_WhenTheRuleCannotBeCreated_LeavesTheConnectionToTheUser()
    {
        using var scope = new Scope();
        scope.Backend.FailMutations = true;

        Assert.False(await scope.Listener.TryApplyWildcardMatchAsync(AppPath, "", Rule()));
        Assert.False(scope.Listener.IsSnoozed(AppPath));
    }

    [Fact]
    public async Task ApplyWildcardMatchAsync_AfterDispose_ReturnsFalseInsteadOfWaiting()
    {
        using var scope = new Scope();
        scope.Tasks.Dispose();

        Assert.False(await scope.Tasks.ApplyWildcardMatchAsync(new ApplyWildcardMatchPayload { AppPath = AppPath, Rule = Rule() })
            .WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken));
    }

    [Fact]
    public void Snooze_UntilRestart_LastsAndIsNotShortenedByAnInternalSnooze()
    {
        using var scope = new Scope();

        scope.Listener.SnoozeNotificationsForApp(AppPath, TimeSpan.MaxValue);
        scope.Listener.SnoozeNotificationsForApp(AppPath, TimeSpan.Zero);

        Assert.True(scope.Listener.IsSnoozed(AppPath));
        scope.Listener.ClearAllSnoozes();
        Assert.False(scope.Listener.IsSnoozed(AppPath));
    }

    [Fact]
    public void UpdateWildcardRule_WhenAnotherDefinitionHasTheTarget_KeepsTheOldRules()
    {
        using var scope = new Scope();
        var other = Rule();
        other.ExeName = "other.exe";
        scope.Wildcards.AddRule(Rule());
        scope.Wildcards.AddRule(other);
        scope.Actions.ApplyWildcardMatch(AppPath, "", Rule());

        scope.Actions.UpdateWildcardRule(Rule(), other);

        Assert.Single(scope.Backend.Rules);
        Assert.Equal(2, scope.Wildcards.GetRules().Count);
        Assert.True(scope.Wildcards.HasSameTarget(other, except: Rule()));
        Assert.False(scope.Wildcards.HasSameTarget(Rule(), except: Rule()));
    }

    [Fact]
    public void UpdateWildcardRule_WhenSaved_RemovesTheOldRules()
    {
        using var scope = new Scope();
        var updated = Rule();
        updated.RemotePorts = "80";
        scope.Wildcards.AddRule(Rule());
        scope.Actions.ApplyWildcardMatch(AppPath, "", Rule());

        scope.Actions.UpdateWildcardRule(Rule(), updated);

        Assert.Empty(scope.Backend.Rules);
        Assert.Equal("80", Assert.Single(scope.Wildcards.GetRules()).RemotePorts);
    }

    [Theory]
    [InlineData("add")]
    [InlineData("update")]
    [InlineData("remove")]
    [InlineData("clear")]
    [InlineData("delete-all")]
    public void FailedDefinitionWrite_PreservesDiskCacheAndGeneratedRules(string operation)
    {
        bool fail = false;
        using var scope = new Scope((path, json) =>
        {
            if (fail) throw new IOException("test: disk full");
            FileUtility.WriteAllTextAtomic(path, json);
        });
        var existing = Rule();
        scope.Wildcards.AddRule(existing);
        scope.Actions.ApplyWildcardMatch(AppPath, "", existing);
        var bytesBefore = File.ReadAllBytes(scope.ConfigPath);
        var firewallBefore = Assert.Single(scope.Backend.Rules);
        var next = Rule();
        next.ExeName = "other.exe";
        fail = true;

        Assert.Throws<IOException>(() =>
        {
            switch (operation)
            {
                case "add": scope.Wildcards.AddRule(next); break;
                case "update": scope.Actions.UpdateWildcardRule(existing, next); break;
                case "remove": scope.Actions.RemoveWildcardRule(existing); break;
                case "clear": scope.Wildcards.ClearRules(); break;
                case "delete-all": scope.Actions.DeleteAllMfwRules(); break;
                default: throw new ArgumentOutOfRangeException(nameof(operation));
            }
        });

        Assert.Equal(bytesBefore, File.ReadAllBytes(scope.ConfigPath));
        Assert.Same(existing, Assert.Single(scope.Wildcards.GetRules()));
        Assert.Same(existing, scope.Wildcards.Match(AppPath));
        Assert.Null(scope.Wildcards.Match(@"C:\Apps\other.exe"));
        Assert.Equal(firewallBefore, Assert.Single(scope.Backend.Rules));
    }

    [Fact]
    public async Task SaveAndApply_WhenSaveFails_DoesNotInstallDerivedRule()
    {
        using var scope = new Scope((_, _) => throw new UnauthorizedAccessException("test: write denied"));
        Assert.False(await scope.Tasks.EnqueueAndWaitAsync(FirewallTaskType.SaveAndApplyWildcardMatch,
            new ApplyWildcardMatchPayload { AppPath = AppPath, Rule = Rule() }, "test save/apply"));
        Assert.Empty(scope.Wildcards.GetRules());
        Assert.Empty(scope.Backend.Rules);
        Assert.False(File.Exists(scope.ConfigPath));
    }

    private static WildcardRule Rule() => new()
    {
        FolderPath = @"C:\Apps",
        ExeName = "demo.exe",
        Action = "Allow (Outbound)",
        Protocol = 6,
        RemotePorts = "443"
    };

    private sealed class Scope : IDisposable
    {
        private readonly string _directory = Path.Combine(Path.GetTempPath(), $"mfw-wildcard-apply-{Guid.NewGuid():N}");

        public InMemoryFirewallBackend Backend { get; } = new();
        public WildcardRuleService Wildcards { get; }
        public FirewallActionsService Actions { get; }
        public BackgroundFirewallTaskService Tasks { get; }
        public FirewallEventListenerService Listener { get; }

        public string ConfigPath => Path.Combine(_directory, "wildcard_rules.json");

        public Scope(Action<string, string>? writeAtomic = null)
        {
            Directory.CreateDirectory(_directory);
            Wildcards = new WildcardRuleService(ConfigPath, writeAtomic);
            var data = new FirewallDataService(
                Wildcards,
                new UwpService(Path.Combine(_directory, "uwp_apps.json")),
                new RuleTimestampService(Path.Combine(_directory, "timestamps.json")),
                Backend);
            Actions = new FirewallActionsService(
                new UserActivityLogger(), null!, null!, null!, Wildcards, data,
                Backend, Backend, Backend, Backend, Backend);
            Tasks = new BackgroundFirewallTaskService(Actions, new UserActivityLogger(), Wildcards, data);
            Listener = new FirewallEventListenerService(data, Wildcards, () => true, _ => { }, null!, null!)
            {
                BackgroundTaskService = Tasks
            };
        }

        public void Dispose()
        {
            Tasks.Dispose();
            Actions.Dispose();
            Wildcards.Dispose();
            Directory.Delete(_directory, recursive: true);
        }
    }
}
