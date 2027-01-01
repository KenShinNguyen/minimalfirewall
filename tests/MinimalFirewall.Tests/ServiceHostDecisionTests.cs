using Firewall.Traffic.ViewModels;
using MinimalFirewall.Tests.Fakes;
using MinimalFirewall.TypedObjects;
using Xunit;

namespace MinimalFirewall.Tests;

public sealed class ServiceHostDecisionTests
{
    private static readonly string Svchost = Path.Combine(Environment.SystemDirectory, "svchost.exe");

    [Fact]
    public void UnknownService_Allow_OnlyOpensTheEndpoint()
    {
        using var scope = new Scope();

        scope.Actions.ProcessPendingConnection(Pending("Unknown Service"), "Allow");

        var rule = Assert.Single(scope.Backend.Rules);
        Assert.Equal("203.0.113.7", rule.RemoteAddresses);
        Assert.Equal("443", rule.RemotePorts);
        Assert.Equal(6, rule.Protocol);
        Assert.Equal((int)Directions.Outgoing, rule.Direction);
        Assert.True(string.IsNullOrEmpty(rule.ServiceName));
    }

    private const string Account = "D:(A;;CC;;;S-1-5-21-1-2-3-1001)";

    private static PendingConnectionViewModel ForAccount(string services = "BITS, UsoSvc")
    {
        var pending = Pending(services);
        pending.ServiceRuleIgnored = true;
        Assert.True(SharedServiceHost.ApplyChoice(pending, [SharedServiceHost.AccountChoice]));
        return pending;
    }

    [Fact]
    public void AccountAllow_IsLimitedToTheAccountAndStopsAsking()
    {
        using var scope = new Scope();
        scope.Actions.ProcessPendingConnection(ForAccount(), "Allow");

        var rule = Assert.Single(scope.Backend.Rules);
        Assert.Equal(Account, rule.LocalUser);
        Assert.Equal(Svchost, rule.ApplicationName);
        Assert.Equal("80,443", rule.RemotePorts);
        Assert.Equal(6, rule.Protocol);
        Assert.Equal((int)Directions.Outgoing, rule.Direction);
        Assert.True(rule.IsAllow);
        Assert.Empty(rule.ServiceName);
    }

    [Fact]
    public void AccountDecision_ReplacesThePreviousOneOfThatAccountOnly()
    {
        using var scope = new Scope();
        scope.Actions.ProcessPendingConnection(ForAccount(), "Block");
        var blocked = Assert.Single(scope.Backend.Rules);
        var other = blocked with { LocalUser = "D:(A;;CC;;;S-1-5-21-1-2-3-1002)" };
        scope.Backend.Seed(other);

        scope.Actions.ProcessPendingConnection(ForAccount(), "Allow");

        Assert.Equal(2, scope.Backend.Rules.Count);
        Assert.Contains(other, scope.Backend.Rules);
        Assert.Contains(blocked with { IsAllow = true }, scope.Backend.Rules);
    }

    [Fact]
    public void AccountTemporaryAllow_ExpiresAndKeepsTheLimits()
    {
        using var scope = new Scope();
        scope.Actions.ProcessPendingConnection(ForAccount(), "TemporaryAllow", TimeSpan.FromMinutes(5));

        var rule = Assert.Single(scope.Backend.Rules);
        Assert.Equal(Account, rule.LocalUser);
        Assert.Equal("80,443", rule.RemotePorts);
        Assert.True(TemporaryGrantExpiryDefinition.IsOwnedRule(rule));
        Assert.True(scope.Actions.TemporaryRuleStore.IsTracked(rule.Name));
    }

    [Fact]
    public void AccountAllow_WithoutAKnownAccountOrPort_CreatesNothing()
    {
        using var scope = new Scope();
        var pending = ForAccount();
        pending.RemotePort = "";
        Assert.Throws<InvalidOperationException>(() => scope.Actions.ProcessPendingConnection(pending, "Allow"));

        scope.Actions.GetAccountCondition = () => throw new InvalidOperationException("No account.");
        Assert.Throws<InvalidOperationException>(() => scope.Actions.ProcessPendingConnection(ForAccount(), "Allow"));
        Assert.Empty(scope.Backend.Rules);
    }

    [Theory]
    [InlineData("S-1-5-21-1-2-3-1001", true)]
    [InlineData("S-1-12-1-1-2-3-4", true)]
    [InlineData("S-1-5-18", false)]
    [InlineData("S-1-5-20", false)]
    [InlineData(null, false)]
    public void OnlyRealUserAccounts_MayLimitARule(string? sid, bool expected) => Assert.Equal(expected, SignedInUser.IsUserAccount(sid));

    [Fact]
    public void AccountLimit_SurvivesReadingAndCreatingTheRuleAgain()
    {
        using var scope = new Scope();
        scope.Actions.ProcessPendingConnection(ForAccount(), "Allow");
        var rule = Assert.Single(scope.Backend.Rules);

        var model = FirewallDataService.CreateAdvancedRuleViewModel(rule);
        Assert.Equal(Account, FirewallRuleCreationMapper.FromViewModel(model, "All", "").LocalUser);
        Assert.Equal(Account, ApplicationRuleReplacementService.ToCreationDefinition(rule).LocalUser);

        // The rule editor does not know the limit.
        model.LocalUser = "";
        model.Description = "Edited";
        new VerifiedRuleReplacement(scope.Backend, scope.Backend, scope.Backend).Apply([rule], model);
        var edited = Assert.Single(scope.Backend.Rules);
        Assert.Equal("Edited", edited.Description);
        Assert.Equal(Account, edited.LocalUser);
    }

    [Fact]
    public void UnknownService_IncomingAllow_LimitsTheLocalPort()
    {
        using var scope = new Scope();
        var pending = Pending("Unknown Service");
        pending.Direction = "Incoming";
        pending.LocalPort = "5000";

        scope.Actions.ProcessPendingConnection(pending, "Allow");

        var rule = Assert.Single(scope.Backend.Rules);
        Assert.Equal("5000", rule.LocalPorts);
        Assert.Equal("*", rule.RemotePorts);
        Assert.Equal("203.0.113.7", rule.RemoteAddresses);
    }

    [Fact]
    public void UnknownService_TemporaryAllow_IsLimitedAndTracked()
    {
        using var scope = new Scope();

        scope.Actions.ProcessPendingConnection(Pending("Unknown Service"), "TemporaryAllow", TimeSpan.FromHours(1));

        var rule = Assert.Single(scope.Backend.Rules);
        Assert.Equal("203.0.113.7", rule.RemoteAddresses);
        Assert.True(scope.Actions.TemporaryRuleStore.IsTracked(rule.Name));
    }

    [Fact]
    public void TemporaryGrant_SchedulerRefusalDoesNotTouchRules()
    {
        using var scope = new Scope();
        scope.Actions.ArmTemporaryExpiry = (_, _, _) => throw new InvalidOperationException("Scheduling refused.");

        Assert.Throws<InvalidOperationException>(() => scope.Actions.ProcessPendingConnection(
            Pending("Unknown Service"), "TemporaryAllow", TimeSpan.FromHours(1)));

        Assert.Empty(scope.Backend.Rules);
        Assert.Empty(scope.Actions.TemporaryRuleStore.GetActiveRules());
    }

    [Fact]
    public void TemporaryGrant_MarksAllSelectedServiceProtocolsAfterOneArm()
    {
        using var scope = new Scope();
        var grants = new List<Guid>();
        scope.Actions.ArmTemporaryExpiry = (grantId, deadline, write) =>
        {
            Assert.Equal(DateTimeKind.Utc, deadline.Kind);
            Assert.Empty(scope.Backend.Rules);
            grants.Add(grantId);
            write();
        };

        scope.Actions.ProcessPendingConnection(Pending("Dnscache"), "TemporaryAllow", TimeSpan.FromMinutes(5));

        var expected = TemporaryGrantExpiryDefinition.Marker(Assert.Single(grants));
        Assert.Equal(2, scope.Backend.Rules.Count);
        Assert.All(scope.Backend.Rules, rule =>
        {
            Assert.Equal(expected, rule.Description);
            Assert.Equal("Dnscache", rule.ServiceName);
            Assert.True(scope.Actions.TemporaryRuleStore.IsTracked(rule.Name));
        });
    }

    [Fact]
    public void TemporaryGrant_PartialSetupRollsBackOnlyThisGrant()
    {
        using var scope = new Scope();
        scope.Actions.ProcessPendingConnection(Pending("Dnscache"), "TemporaryAllow", TimeSpan.FromHours(1));
        var before = scope.Backend.Rules.ToArray();
        scope.Actions.ArmTemporaryExpiry = (_, _, write) =>
        {
            write();
            throw new InvalidOperationException("Setup failed after write.");
        };

        Assert.Throws<InvalidOperationException>(() => scope.Actions.ProcessPendingConnection(
            Pending("Dnscache"), "TemporaryAllow", TimeSpan.FromHours(1)));

        Assert.Equal(before, scope.Backend.Rules);
        Assert.Equal(before.Length, scope.Actions.TemporaryRuleStore.GetActiveRules().Count);
    }

    [Fact]
    public void UnknownService_WithoutARemoteAddress_CreatesNothingAndReportsIt()
    {
        using var scope = new Scope();
        var pending = Pending("");
        pending.RemoteAddress = "";

        Assert.Throws<InvalidOperationException>(() => scope.Actions.ProcessPendingConnection(pending, "Allow"));

        Assert.Empty(scope.Backend.Rules);
    }

    [Theory]
    [InlineData("Allow")]
    [InlineData("Block")]
    public async Task Dashboard_FailedDecision_IsReportedAndReturnsToTheListWithoutAPhantomRule(string decision)
    {
        using var scope = new Scope();
        using var viewModel = scope.CreateViewModel();
        scope.Backend.SnapshotFailures = [new FirewallRuleOperationFailure("Broken vendor rule", new InvalidOperationException())];
        var pending = Pending("");
        pending.AppPath = Path.Combine(Environment.SystemDirectory, "notepad.exe");
        var messages = new List<string>();
        scope.Tasks.UserChangeFailed += messages.Add;

        bool applied = await viewModel.ApplyDecisionAsync(
            new ProcessPendingConnectionPayload { PendingConnection = pending, Decision = decision }, "Processing");

        Assert.False(applied);
        Assert.Contains("Broken vendor rule", Assert.Single(messages));
        Assert.Same(pending, Assert.Single(viewModel.PendingConnections));
        Assert.Empty(viewModel.AllAggregatedRules);
        Assert.Empty(scope.Backend.Rules);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Dashboard_TemporaryAllow_SilencesTheAppOnlyWhenItWasGranted(bool granted)
    {
        using var scope = new Scope();
        using var viewModel = scope.CreateViewModel();
        if (!granted)
            scope.Actions.ArmTemporaryExpiry = (_, _, _) => throw new InvalidOperationException("Scheduling refused.");
        var pending = Pending("Dnscache");

        viewModel.ProcessTemporaryDashboardAction(pending, "TemporaryAllow", TimeSpan.FromHours(1));
        await scope.Tasks.WhenIdleAsync().WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);

        // The short snooze while the decision is applied lasts at most ten seconds.
        bool IsSilencedForLong() => scope.Listener.SnoozedUntil(pending.AppPath) > DateTime.UtcNow.AddMinutes(30);
        bool settled = SpinWait.SpinUntil(
            () => granted ? IsSilencedForLong() : viewModel.PendingConnections.Contains(pending), TimeSpan.FromSeconds(30));
        Assert.True(settled);
        Assert.Equal(granted, IsSilencedForLong());
    }

    [Fact]
    public async Task Dashboard_Allow_CreatesRulesForTheChosenServicesOnlyAndClosesThePopup()
    {
        using var scope = new Scope();
        using var viewModel = scope.CreateViewModel();
        var pending = Pending("Dnscache, BITS");
        pending.ServicesConfirmed = true;
        PendingConnectionViewModel? processed = null;
        viewModel.DashboardActionProcessed += p => processed = p;

        viewModel.ProcessDashboardAction(pending, "Allow");
        await scope.Tasks.WhenIdleAsync().WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);

        // The extra rule used to name the service "Dnscache, BITS", which matches nothing.
        Assert.Equal(
            new[] { "BITS", "Dnscache" },
            scope.Backend.Rules.Select(rule => rule.ServiceName).Distinct().Order());
        Assert.Same(pending, processed);
        Assert.Empty(viewModel.AllAggregatedRules);
    }

    private static PendingConnectionViewModel Pending(string services) => new()
    {
        AppPath = Svchost,
        ServiceName = services,
        Direction = "Outgoing",
        Protocol = "6",
        RemoteAddress = "203.0.113.7",
        RemotePort = "443",
        LocalPort = "50000"
    };

    private sealed class Scope : IDisposable
    {
        private readonly string _directory = Path.Combine(Path.GetTempPath(), $"mfw-svchost-{Guid.NewGuid():N}");
        private readonly WildcardRuleService _wildcards;
        private readonly FirewallDataService _data;
        private readonly FirewallEventListenerService _listener;

        public InMemoryFirewallBackend Backend { get; } = new();
        public FirewallEventListenerService Listener => _listener;
        public FirewallActionsService Actions { get; }
        public BackgroundFirewallTaskService Tasks { get; }

        public Scope()
        {
            Directory.CreateDirectory(_directory);
            _wildcards = new WildcardRuleService(Path.Combine(_directory, "wildcard_rules.json"));
            _data = new FirewallDataService(
                _wildcards,
                new UwpService(Path.Combine(_directory, "uwp_apps.json")),
                new RuleTimestampService(Path.Combine(_directory, "timestamps.json")),
                Backend);
            _listener = new FirewallEventListenerService(_data, _wildcards, () => true, _ => { }, null!, null!);
            Actions = new FirewallActionsService(
                new UserActivityLogger(), _listener, null!, null!, _wildcards, _data,
                Backend, Backend, Backend, Backend, Backend)
            {
                ArmTemporaryExpiry = (_, _, write) => write(),
                GetAccountCondition = () => Account,
                TemporaryRuleStore = new TemporaryRuleManager(Path.Combine(_directory, "temporary_rules.json"))
            };
            Tasks = new BackgroundFirewallTaskService(Actions, new UserActivityLogger(), _wildcards, _data);
        }

        public MainViewModel CreateViewModel() => new(
            ruleUpdateBackend: null!,
            wildcardRuleService: _wildcards,
            backgroundTaskService: Tasks,
            dataService: _data,
            firewallSentryService: null!,
            trafficMonitorViewModel: new TrafficMonitorViewModel(),
            eventListenerService: _listener,
            appSettings: null!,
            activityLogger: null!,
            actionsService: Actions,
            startBackgroundServices: false);

        public void Dispose()
        {
            Tasks.Dispose();
            Actions.Dispose();
            _wildcards.Dispose();
            Directory.Delete(_directory, recursive: true);
        }
    }
}
