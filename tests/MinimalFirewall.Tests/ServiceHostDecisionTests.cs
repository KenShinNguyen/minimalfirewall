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
    public void UnknownService_WithoutARemoteAddress_CreatesNothing()
    {
        using var scope = new Scope();
        var pending = Pending("");
        pending.RemoteAddress = "";

        scope.Actions.ProcessPendingConnection(pending, "Allow");

        Assert.Empty(scope.Backend.Rules);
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
