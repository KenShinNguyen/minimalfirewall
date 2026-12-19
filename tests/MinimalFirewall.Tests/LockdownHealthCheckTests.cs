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

    [Fact]
    public void FindInactiveLockdownRules_ReportsDhcpAndDnsThatFailedToBeCreated()
    {
        var backend = new StatefulSystemRuleBackend();
        backend.FailEnsure.Add(FirewallActionsService.DnsClientRuleName);
        backend.FailEnsure.Add("Minimal Firewall System - DHCP Client");
        var service = new FirewallActionsService(
            new UserActivityLogger(), null!, null!, null!, null!, null!,
            new FakePolicyBackend(), backend);

        service.EnsureLockdownPrerequisitesOnStartup();

        // The failed rules were never tracked as "ensured"; the check must still name them.
        var inactive = service.FindInactiveLockdownRules();
        Assert.Contains("Minimal Firewall System - DHCP Client", inactive);
        Assert.Contains(FirewallActionsService.DnsClientRuleName, inactive);
        Assert.Equal(2, inactive.Count);
        Assert.Equal(LockdownHealthStatus.Unhealthy,
            new LockdownHealthReport(inactive, NetworkConnectivity.Unknown, NetworkConnectivity.Internet).Status);
    }

    [Fact]
    public void FindInactiveLockdownRules_FailedRuleWhoseStateCannotBeRead_IsStillReported()
    {
        var backend = new StatefulSystemRuleBackend { Unreadable = true };
        backend.FailEnsure.Add("Minimal Firewall System - DHCP Client");
        var service = new FirewallActionsService(
            new UserActivityLogger(), null!, null!, null!, null!, null!,
            new FakePolicyBackend(), backend);

        service.EnsureLockdownPrerequisitesOnStartup();

        Assert.Equal(new[] { "Minimal Firewall System - DHCP Client" }, service.FindInactiveLockdownRules());
        // The other required rules could not be read and keep the result Indeterminate, not Healthy.
        Assert.Equal(FirewallActionsService.RequiredLockdownAllowRules(false).Count - 1, service.CountUnverifiableLockdownRules());
    }

    [Fact]
    public void FindInactiveLockdownRules_ChecksEveryRequiredRule_NotOnlyThoseCreatedThisSession()
    {
        // e.g. Lockdown was already on when the app started and nothing was created yet.
        var backend = new StatefulSystemRuleBackend();
        var service = new FirewallActionsService(
            new UserActivityLogger(), null!, null!, null!, null!, null!,
            new FakePolicyBackend(), backend);

        var inactive = service.FindInactiveLockdownRules();

        Assert.Equal(FirewallActionsService.RequiredLockdownAllowRules(false).Count, inactive.Count);
        Assert.Contains("Minimal Firewall System - DHCP Client", inactive);
        Assert.Contains(FirewallActionsService.DnsClientRuleName, inactive);
        Assert.Contains(FirewallActionsService.DnsClientTcpRuleName, inactive);
        Assert.DoesNotContain(FirewallActionsService.SmbInternetBlockRuleName, inactive);
    }

    [Fact]
    public void RequiredLockdownAllowRules_AreAllowRulesAndIncludeWslRelayOnlyWithWslSupport()
    {
        var withoutWsl = FirewallActionsService.RequiredLockdownAllowRules(false);
        var withWsl = FirewallActionsService.RequiredLockdownAllowRules(true);

        Assert.All(withWsl, rule => Assert.Equal(SystemFirewallRuleAction.Allow, rule.Action));
        Assert.DoesNotContain(withoutWsl, rule => rule.Name == FirewallActionsService.WslRelayRuleName);
        Assert.Contains(withWsl, rule => rule.Name == FirewallActionsService.WslRelayRuleName);
    }

    [Theory]
    [InlineData(NetworkConnectivity.Internet, NetworkConnectivity.Internet, 0, LockdownHealthStatus.Healthy)]
    [InlineData(NetworkConnectivity.Unknown, NetworkConnectivity.LocalOnly, 0, LockdownHealthStatus.Indeterminate)]
    [InlineData(NetworkConnectivity.Unknown, NetworkConnectivity.None, 0, LockdownHealthStatus.Indeterminate)]
    [InlineData(NetworkConnectivity.LocalOnly, NetworkConnectivity.LocalOnly, 0, LockdownHealthStatus.Indeterminate)]
    [InlineData(NetworkConnectivity.Unknown, NetworkConnectivity.Internet, 0, LockdownHealthStatus.Healthy)]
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

        public HashSet<string> FailEnsure { get; } = new(StringComparer.OrdinalIgnoreCase);

        public bool Unreadable { get; set; }

        public SystemFirewallRuleOperationResult EnsureRule(SystemFirewallRuleDefinition definition)
        {
            if (FailEnsure.Contains(definition.Name))
            {
                return SystemFirewallRuleOperationResult.Failure("Simulated create failure.");
            }

            Live.Add(definition.Name);
            return SystemFirewallRuleOperationResult.Success();
        }

        public SystemFirewallRuleOperationResult RemoveRule(string ruleName)
        {
            Live.Remove(ruleName);
            return SystemFirewallRuleOperationResult.Success();
        }

        public SystemFirewallRuleState GetRuleState(SystemFirewallRuleDefinition definition)
            => Unreadable ? SystemFirewallRuleState.Unknown
            : Live.Contains(definition.Name) ? SystemFirewallRuleState.Active : SystemFirewallRuleState.Missing;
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
