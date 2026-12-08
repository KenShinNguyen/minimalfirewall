using Xunit;

namespace MinimalFirewall.Tests;

public sealed class LockdownHealthCheckTests
{
    [Theory]
    [InlineData(0x40, NetworkConnectivity.Internet)]
    [InlineData(0x400, NetworkConnectivity.Internet)]
    [InlineData(0x40 | 0x200, NetworkConnectivity.Internet)]
    [InlineData(0x20, NetworkConnectivity.LocalOnly)]
    [InlineData(0x10, NetworkConnectivity.LocalOnly)]
    [InlineData(0x200, NetworkConnectivity.LocalOnly)]
    [InlineData(0x1, NetworkConnectivity.None)]
    [InlineData(0, NetworkConnectivity.None)]
    public void ConnectivityFlags_MapToState(int flags, NetworkConnectivity expected)
    {
        Assert.Equal(expected, WindowsNetworkConnectivityReader.FromFlags(flags));
    }

    [Theory]
    [InlineData(NetworkConnectivity.Internet, NetworkConnectivity.LocalOnly, true)]
    [InlineData(NetworkConnectivity.Internet, NetworkConnectivity.None, true)]
    [InlineData(NetworkConnectivity.Internet, NetworkConnectivity.Internet, false)]
    [InlineData(NetworkConnectivity.Internet, NetworkConnectivity.Unknown, false)]
    [InlineData(NetworkConnectivity.LocalOnly, NetworkConnectivity.None, false)]
    [InlineData(NetworkConnectivity.Unknown, NetworkConnectivity.None, false)]
    public void Report_FlagsOnlyALossOfInternet(NetworkConnectivity before, NetworkConnectivity after, bool expected)
    {
        var report = new LockdownHealthReport([], before, after);

        Assert.Equal(expected, report.LostInternet);
        Assert.Equal(expected, report.HasProblem);
    }

    [Fact]
    public void Report_ListsInactiveRules()
    {
        var report = new LockdownHealthReport(["Minimal Firewall System - DHCP Client"], NetworkConnectivity.Unknown, NetworkConnectivity.Unknown);

        Assert.True(report.HasProblem);
        Assert.Contains("DHCP Client", report.Describe());
    }

    [Fact]
    public async Task RunAsync_ReportsLostInternet()
    {
        var report = await LockdownHealthCheck.RunAsync(
            NetworkConnectivity.Internet,
            () => [],
            new FixedReader(NetworkConnectivity.LocalOnly),
            TimeSpan.Zero,
            () => true,
            TestContext.Current.CancellationToken);

        Assert.NotNull(report);
        Assert.True(report!.LostInternet);
    }

    [Fact]
    public async Task RunAsync_HealthyLockdown_ReportsNothing()
    {
        var report = await LockdownHealthCheck.RunAsync(
            NetworkConnectivity.Internet,
            () => [],
            new FixedReader(NetworkConnectivity.Internet),
            TimeSpan.Zero,
            () => true,
            TestContext.Current.CancellationToken);

        Assert.Null(report);
    }

    [Fact]
    public async Task RunAsync_LockdownTurnedOffMeanwhile_ReportsNothing()
    {
        var reader = new FixedReader(NetworkConnectivity.None);

        var report = await LockdownHealthCheck.RunAsync(
            NetworkConnectivity.Internet,
            () => ["rule"],
            reader,
            TimeSpan.Zero,
            () => false,
            TestContext.Current.CancellationToken);

        Assert.Null(report);
        Assert.Equal(0, reader.Reads);
    }

    [Fact]
    public async Task RunAsync_Cancelled_Throws()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => LockdownHealthCheck.RunAsync(
            NetworkConnectivity.Internet,
            () => ["rule"],
            new FixedReader(NetworkConnectivity.None),
            TimeSpan.FromSeconds(30),
            () => true,
            cts.Token));
    }

    [Fact]
    public void FindInactiveLockdownRules_ReportsMissingAllowRulesOnly()
    {
        var backend = new StatefulSystemRuleBackend();
        var service = new FirewallActionsService(
            new UserActivityLogger(), null!, null!, null!, null!, null!,
            new FakePolicyBackend(), backend);

        service.EnsureLockdownPrerequisitesOnStartup();
        Assert.Empty(service.FindInactiveLockdownRules());
        Assert.Equal(0, service.CountUnverifiableLockdownRules());

        backend.Live.Remove("Minimal Firewall System - DHCP Client");
        backend.Live.Remove(FirewallActionsService.SmbInternetBlockRuleName);

        // The SMB rule blocks traffic; its absence cannot take Windows offline.
        Assert.Equal(new[] { "Minimal Firewall System - DHCP Client" }, service.FindInactiveLockdownRules());
    }

    [Theory]
    [InlineData(NetworkConnectivity.Internet, NetworkConnectivity.Internet, 0, LockdownHealthStatus.Healthy)]
    [InlineData(NetworkConnectivity.Unknown, NetworkConnectivity.LocalOnly, 0, LockdownHealthStatus.Healthy)]
    [InlineData(NetworkConnectivity.Internet, NetworkConnectivity.Unknown, 0, LockdownHealthStatus.Indeterminate)]
    [InlineData(NetworkConnectivity.Internet, NetworkConnectivity.Internet, 2, LockdownHealthStatus.Indeterminate)]
    [InlineData(NetworkConnectivity.Internet, NetworkConnectivity.None, 2, LockdownHealthStatus.Unhealthy)]
    public void Status_SeparatesHealthyFromCouldNotCheck(NetworkConnectivity before, NetworkConnectivity after, int unverified, LockdownHealthStatus expected)
    {
        Assert.Equal(expected, new LockdownHealthReport([], before, after, unverified).Status);
    }

    [Fact]
    public async Task RunAsync_KeepsCheckingUntilWindowsNoticesTheLoss()
    {
        // Windows reports the change late: the first reading still says Internet.
        var reader = new SequenceReader(NetworkConnectivity.Internet, NetworkConnectivity.LocalOnly, NetworkConnectivity.LocalOnly);

        var report = await LockdownHealthCheck.RunAsync(
            NetworkConnectivity.Internet,
            () => [],
            reader,
            new[] { TimeSpan.Zero, TimeSpan.Zero, TimeSpan.Zero },
            () => true,
            TestContext.Current.CancellationToken);

        Assert.NotNull(report);
        Assert.True(report!.LostInternet);
        Assert.Equal(2, reader.Reads);
    }

    [Fact]
    public async Task RunAsync_UnknownNetworkStatus_IsNotReportedAsAProblem()
    {
        var report = await LockdownHealthCheck.RunAsync(
            NetworkConnectivity.Internet,
            () => [],
            new FixedReader(NetworkConnectivity.Unknown),
            new[] { TimeSpan.Zero, TimeSpan.Zero },
            () => true,
            TestContext.Current.CancellationToken,
            () => 1);

        Assert.Null(report);
    }

    private sealed class SequenceReader(params NetworkConnectivity[] values) : INetworkConnectivityReader
    {
        public int Reads { get; private set; }

        public NetworkConnectivity Read() => values[Math.Min(Reads++, values.Length - 1)];
    }

    private sealed class FixedReader(NetworkConnectivity value) : INetworkConnectivityReader
    {
        public int Reads { get; private set; }

        public NetworkConnectivity Read()
        {
            Reads++;
            return value;
        }
    }

    private sealed class StatefulSystemRuleBackend : ISystemFirewallRuleBackend
    {
        public HashSet<string> Live { get; } = new(StringComparer.OrdinalIgnoreCase);

        public SystemFirewallRuleOperationResult EnsureRule(SystemFirewallRuleDefinition definition)
        {
            Live.Add(definition.Name);
            return SystemFirewallRuleOperationResult.Success();
        }

        public SystemFirewallRuleOperationResult RemoveRule(string ruleName)
        {
            Live.Remove(ruleName);
            return SystemFirewallRuleOperationResult.Success();
        }

        public SystemFirewallRuleState GetRuleState(SystemFirewallRuleDefinition definition)
            => Live.Contains(definition.Name) ? SystemFirewallRuleState.Active : SystemFirewallRuleState.Missing;
    }

    private sealed class FakePolicyBackend : IFirewallBackend
    {
        public FirewallPolicyState GetDefaultOutboundState() => FirewallPolicyState.Allow;

        public FirewallOutboundAction LastAction { get; private set; }

        public FirewallPolicyOperationResult SetDefaultOutboundAction(FirewallOutboundAction action)
        {
            LastAction = action;
            return new() { RequestedAction = action, Succeeded = true };
        }
    }
}
