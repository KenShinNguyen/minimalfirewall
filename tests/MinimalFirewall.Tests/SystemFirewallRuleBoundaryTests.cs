using Xunit;

namespace MinimalFirewall.Tests;

public sealed class SystemFirewallRuleBoundaryTests
{
    [Fact]
    public void ManageSystemRule_EnableNewRule_DelegatesEnsureWithoutDuplicate()
    {
        var backend = new FakeSystemFirewallRuleBackend();
        var service = new TestableFirewallActionsService(backend);

        var succeeded = service.CallManageSystemRule("System Rule", "Description", "svchost.exe", "CryptSvc", SystemFirewallRuleProtocol.Tcp, "80,443", "*", true);

        Assert.True(succeeded);
        Assert.Single(backend.EnsureCalls);
        Assert.Empty(backend.RemoveCalls);
        Assert.Equal("System Rule", backend.EnsureCalls[0].Name);
    }

    [Fact]
    public void ManageSystemRule_EnableExistingDisabledRule_UsesEnsureWithoutDuplicate()
    {
        var backend = new FakeSystemFirewallRuleBackend();
        var service = new TestableFirewallActionsService(backend);

        var succeeded = service.CallManageSystemRule("Existing Disabled Rule", "Description", "svchost.exe", "Dhcp", SystemFirewallRuleProtocol.Udp, "67", "68", true);

        Assert.True(succeeded);
        Assert.Single(backend.EnsureCalls);
        Assert.Empty(backend.RemoveCalls);
    }

    [Fact]
    public void ManageSystemRule_DisableExistingRule_DelegatesRemove()
    {
        var backend = new FakeSystemFirewallRuleBackend();
        var service = new TestableFirewallActionsService(backend);

        var succeeded = service.CallManageSystemRule("System Rule", "Description", "svchost.exe", "CryptSvc", SystemFirewallRuleProtocol.Tcp, "80,443", "*", false);

        Assert.True(succeeded);
        Assert.Empty(backend.EnsureCalls);
        Assert.Single(backend.RemoveCalls);
        Assert.Equal("System Rule", backend.RemoveCalls[0]);
    }

    [Fact]
    public void ToggleLockdown_SystemRuleBackendFailure_FailsClosedAndNotifies()
    {
        var policyBackend = new FakeFirewallBackend(FirewallPolicyState.Allow);
        var systemBackend = new FakeSystemFirewallRuleBackend
        {
            EnsureResult = SystemFirewallRuleOperationResult.Failure("system rule backend failed")
        };
        var service = new FailingPreparationFirewallActionsService(policyBackend, systemBackend);

        service.ToggleLockdown();

        Assert.Equal(1, service.PrepareCalls);
        Assert.Equal(0, service.CompleteCalls);
        Assert.Single(service.LockdownMessages);
        Assert.Equal("Lockdown Error", service.LockdownMessages[0].Caption);
        Assert.Contains("system rule backend failed", service.LockdownMessages[0].Text);
    }

    [Fact]
    public void EnsureLockdownPrerequisitesOnStartup_EnsuresNetworkStatusRuleForNlaSvc()
    {
        var backend = new FakeSystemFirewallRuleBackend();
        var service = new TestableFirewallActionsService(backend);

        service.EnsureLockdownPrerequisitesOnStartup();

        var ncsi = Assert.Single(backend.EnsureCalls, rule => rule.ServiceName == "NlaSvc");
        Assert.Equal(SystemFirewallRuleDirection.Outbound, ncsi.Direction);
        Assert.Equal(SystemFirewallRuleAction.Allow, ncsi.Action);
        Assert.Equal(SystemFirewallRuleProtocol.Tcp, ncsi.Protocol);
        Assert.Contains(backend.EnsureCalls, rule => rule.ServiceName == "Dhcp");
        Assert.Contains(backend.EnsureCalls, rule => rule.ServiceName == "Dnscache");
        // WSL support is off by default, so only the WSL relay rule is taken away.
        Assert.Equal([FirewallActionsService.WslRelayRuleName], backend.RemoveCalls);
    }

    [Fact]
    public void LockdownPrerequisites_WithoutWslSupport_LimitKernelToLocalSubnetAndRemoveRelay()
    {
        var backend = new FakeSystemFirewallRuleBackend();
        var service = new TestableFirewallActionsService(backend);

        service.CallPrepareLockdownPrerequisites(true);

        var kernel = Assert.Single(backend.EnsureCalls, rule => rule.Name == FirewallActionsService.KernelRuleName);
        Assert.Equal("System", kernel.ApplicationName);
        Assert.Equal(SystemFirewallRuleAction.Allow, kernel.Action);
        Assert.Equal("LocalSubnet", kernel.RemoteAddresses);
        Assert.DoesNotContain(backend.EnsureCalls, rule => rule.Name == FirewallActionsService.WslRelayRuleName);
        Assert.Contains(FirewallActionsService.WslRelayRuleName, backend.RemoveCalls);
        Assert.DoesNotContain(backend.EnsureCalls, rule =>
            rule.Action == SystemFirewallRuleAction.Allow &&
            rule.ApplicationName == "System" &&
            SystemFirewallRuleMapper.IsAnyAddress(rule.RemoteAddresses));
    }

    [Fact]
    public void LockdownPrerequisites_WithWslSupport_OpenKernelAndRelayButKeepSmbBlock()
    {
        var backend = new FakeSystemFirewallRuleBackend();
        var service = new TestableFirewallActionsService(backend) { WslSupportEnabled = true };

        service.CallPrepareLockdownPrerequisites(true);

        var kernel = Assert.Single(backend.EnsureCalls, rule => rule.Name == FirewallActionsService.KernelRuleName);
        Assert.Equal("*", kernel.RemoteAddresses);
        Assert.Contains(backend.EnsureCalls, rule => rule.Name == FirewallActionsService.WslRelayRuleName);
        Assert.Contains(backend.EnsureCalls, rule => rule.Name == FirewallActionsService.SmbInternetBlockRuleName);
        Assert.Empty(backend.RemoveCalls);
    }

    [Fact]
    public void LockdownPrerequisites_AlwaysBlockSmbAndNetBiosToInternet()
    {
        var backend = new FakeSystemFirewallRuleBackend();
        var service = new TestableFirewallActionsService(backend);

        service.CallPrepareLockdownPrerequisites(true);

        var smb = Assert.Single(backend.EnsureCalls, rule => rule.Name == FirewallActionsService.SmbInternetBlockRuleName);
        Assert.Equal(SystemFirewallRuleDirection.Outbound, smb.Direction);
        Assert.Equal(SystemFirewallRuleAction.Block, smb.Action);
        Assert.Equal(SystemFirewallRuleProtocol.Tcp, smb.Protocol);
        Assert.Equal("139,445", smb.RemotePorts);
        Assert.Equal(string.Empty, smb.ApplicationName);
        Assert.Equal(FirewallActionsService.InternetRemoteAddresses, smb.RemoteAddresses);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void LockdownPrerequisites_Disable_RemovesEveryLockdownSystemRule(bool wslSupport)
    {
        var backend = new FakeSystemFirewallRuleBackend();
        var service = new TestableFirewallActionsService(backend) { WslSupportEnabled = wslSupport };

        service.CallPrepareLockdownPrerequisites(false);

        Assert.Empty(backend.EnsureCalls);
        Assert.Contains(FirewallActionsService.KernelRuleName, backend.RemoveCalls);
        Assert.Contains(FirewallActionsService.WslRelayRuleName, backend.RemoveCalls);
        Assert.Contains(FirewallActionsService.SmbInternetBlockRuleName, backend.RemoveCalls);
    }

    [Fact]
    public void LockdownPrerequisites_ServiceRulesUseTheFullSvchostPath()
    {
        var backend = new FakeSystemFirewallRuleBackend();
        var service = new TestableFirewallActionsService(backend);

        service.CallPrepareLockdownPrerequisites(true);

        var serviceRules = backend.EnsureCalls.Where(rule => !string.IsNullOrEmpty(rule.ServiceName)).ToList();
        Assert.NotEmpty(serviceRules);
        Assert.All(serviceRules, rule =>
        {
            Assert.Equal(FirewallActionsService.SvchostPath, rule.ApplicationName);
            string expanded = Environment.ExpandEnvironmentVariables(rule.ApplicationName);
            Assert.True(Path.IsPathFullyQualified(expanded), expanded);
            Assert.True(File.Exists(expanded), expanded);
        });
    }

    [Fact]
    public void LockdownPrerequisites_KeepClockAndIpv6Configuration()
    {
        var backend = new FakeSystemFirewallRuleBackend();
        var service = new TestableFirewallActionsService(backend);

        service.CallPrepareLockdownPrerequisites(true);

        var ntp = Assert.Single(backend.EnsureCalls, rule => rule.Name == FirewallActionsService.NtpRuleName);
        Assert.Equal("W32Time", ntp.ServiceName);
        Assert.Equal(SystemFirewallRuleProtocol.Udp, ntp.Protocol);
        Assert.Equal("123", ntp.RemotePorts);

        var dhcpv6 = Assert.Single(backend.EnsureCalls, rule => rule.Name == FirewallActionsService.Dhcpv6RuleName);
        Assert.Equal("Dhcp", dhcpv6.ServiceName);
        Assert.Equal("547", dhcpv6.RemotePorts);
        Assert.Equal("546", dhcpv6.LocalPorts);
    }

    [Theory]
    [InlineData(@"%SystemRoot%\System32\svchost.exe", @"%SystemRoot%\System32\svchost.exe", true)]
    [InlineData(@"%SystemRoot%\system32\SVCHOST.EXE", @"%SystemRoot%\System32\svchost.exe", true)]
    [InlineData("System", "System", true)]
    [InlineData(null, "", true)]
    [InlineData("svchost.exe", @"%SystemRoot%\System32\svchost.exe", false)]
    [InlineData(@"C:\Other\svchost.exe", @"%SystemRoot%\System32\svchost.exe", false)]
    [InlineData(null, @"%SystemRoot%\System32\svchost.exe", false)]
    public void SameApplication_ExpandsVariablesAndRejectsBareNames(string? live, string defined, bool expected)
    {
        Assert.Equal(expected, SystemFirewallRuleMapper.SameApplication(live, defined));
    }

    [Fact]
    public void SameApplication_MatchesTheExpandedSystemPath()
    {
        string expanded = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "svchost.exe");

        Assert.True(SystemFirewallRuleMapper.SameApplication(expanded.ToUpperInvariant(), FirewallActionsService.SvchostPath));
    }

    [Fact]
    public void HasSameShape_ReplacesRuleWrittenWithBareSvchostName()
    {
        var definition = new SystemFirewallRuleDefinition(
            "Rule", "Description", FirewallActionsService.SvchostPath, "Dhcp",
            SystemFirewallRuleDirection.Outbound, SystemFirewallRuleAction.Allow, SystemFirewallRuleProtocol.Udp,
            "67", "68", Enabled: true);
        const NetFwTypeLib.NET_FW_RULE_DIRECTION_ Out = NetFwTypeLib.NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_OUT;
        const NetFwTypeLib.NET_FW_ACTION_ Allow = NetFwTypeLib.NET_FW_ACTION_.NET_FW_ACTION_ALLOW;

        Assert.False(SystemFirewallRuleMapper.HasSameShape(definition, Out, Allow, 17, "svchost.exe", "Dhcp"));
        Assert.True(SystemFirewallRuleMapper.HasSameShape(definition, Out, Allow, 17, FirewallActionsService.SvchostPath, "Dhcp"));
    }

    [Theory]
    [InlineData("Dhcp", true)]
    [InlineData("DHCP", true)]
    [InlineData("Dnscache", false)]
    [InlineData("*", false)]
    [InlineData(null, false)]
    public void HasSameShape_RequiresTheSpecificService(string? liveService, bool expected)
    {
        var definition = new SystemFirewallRuleDefinition("dhcp", "", FirewallActionsService.SvchostPath, "Dhcp",
            SystemFirewallRuleDirection.Outbound, SystemFirewallRuleAction.Allow, SystemFirewallRuleProtocol.Udp,
            "67", "68", Enabled: true);
        Assert.Equal(expected, SystemFirewallRuleMapper.HasSameShape(definition,
            NetFwTypeLib.NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_OUT, NetFwTypeLib.NET_FW_ACTION_.NET_FW_ACTION_ALLOW,
            17, FirewallActionsService.SvchostPath, liveService));
    }

    [Theory]
    [InlineData(int.MaxValue, "All", "*", "*", "53,443,853", true)]
    [InlineData(7, "wireless,LAN,RemoteAccess", null, null, "853, 53,443", true)]
    [InlineData(3, "All", "*", "*", "53,443,853", false)]
    [InlineData(7, "LAN", "*", "*", "53,443,853", false)]
    [InlineData(7, "All", "127.0.0.1", "*", "53,443,853", false)]
    [InlineData(7, "All", "*", "80", "53,443,853", false)]
    [InlineData(7, "All", "*", "*", "443,853", false)]
    [InlineData(7, "All", "*", "*", "*", false)]
    public void SystemRules_RequireMatchingScope(int profiles, string types, string? localAddress,
        string? localPorts, string remotePorts, bool expected)
    {
        var definition = new SystemFirewallRuleDefinition("dns", "", FirewallActionsService.SvchostPath, "Dnscache",
            SystemFirewallRuleDirection.Outbound, SystemFirewallRuleAction.Allow, SystemFirewallRuleProtocol.Tcp,
            "53,443,853", "*", Enabled: true);
        Assert.Equal(expected, SystemFirewallRuleMapper.HasExpectedNetworkScope(
            definition, profiles, types, null, localAddress, localPorts, remotePorts));
        Assert.False(SystemFirewallRuleMapper.HasExpectedNetworkScope(
            definition, profiles, types, new[] { "Ethernet" }, localAddress, localPorts, remotePorts));
    }

    [Theory]
    [InlineData("8.8.8.8")]
    [InlineData("1.1.1.1")]
    [InlineData("20.42.0.1")]
    [InlineData("172.32.0.1")]
    [InlineData("223.255.255.254")]
    [InlineData("2606:4700:4700::1111")]
    public void InternetRemoteAddresses_CoverPublicAddresses(string address)
    {
        Assert.True(IsInRanges(FirewallActionsService.InternetRemoteAddresses, address));
    }

    [Theory]
    [InlineData("10.1.2.3")]
    [InlineData("172.16.0.1")]
    [InlineData("172.31.255.255")]
    [InlineData("192.168.1.10")]
    [InlineData("100.64.0.1")]
    [InlineData("100.127.255.255")]
    [InlineData("169.254.10.10")]
    [InlineData("127.0.0.1")]
    [InlineData("224.0.0.251")]
    [InlineData("fe80::1")]
    [InlineData("fd00::1")]
    [InlineData("::1")]
    public void InternetRemoteAddresses_LeaveLocalAndPrivateNetworksAlone(string address)
    {
        Assert.False(IsInRanges(FirewallActionsService.InternetRemoteAddresses, address));
    }

    [Fact]
    public void HasSameShape_ReplacesKernelRuleWhenItsAddressScopeChanged()
    {
        var narrowed = FirewallActionsService.KernelRuleDefinition(wslSupport: false);
        const NetFwTypeLib.NET_FW_RULE_DIRECTION_ Out = NetFwTypeLib.NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_OUT;
        const NetFwTypeLib.NET_FW_ACTION_ Allow = NetFwTypeLib.NET_FW_ACTION_.NET_FW_ACTION_ALLOW;

        // A broad rule left by an older version must not count as the narrowed one.
        Assert.False(SystemFirewallRuleMapper.HasSameShape(narrowed, Out, Allow, 256, "System", null, "*"));
        Assert.True(SystemFirewallRuleMapper.HasSameShape(narrowed, Out, Allow, 256, "System", null, "LocalSubnet"));
        Assert.True(SystemFirewallRuleMapper.HasSameShape(narrowed, Out, Allow, 256, "System", null, "localsubnet"));
        // Callers that do not read addresses keep the old comparison.
        Assert.True(SystemFirewallRuleMapper.HasSameShape(narrowed, Out, Allow, 256, "System", null));
    }

    [Theory]
    [InlineData("*", "")]
    [InlineData("*", null)]
    [InlineData("LocalSubnet", "LOCALSUBNET")]
    [InlineData("10.0.0.0-10.255.255.255", "10.0.0.0/255.0.0.0")]
    [InlineData("10.0.0.0-10.255.255.255", "10.0.0.0/8")]
    [InlineData("2000::-3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "2000::/3")]
    [InlineData("2000::-3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "2000::-3FFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF")]
    [InlineData("1.2.3.4", "1.2.3.4/255.255.255.255")]
    [InlineData("1.0.0.0-9.255.255.255,LocalSubnet", "LocalSubnet, 1.0.0.0-9.255.255.255")]
    public void SameAddressScope_TreatsEquivalentSpellingsAsEqual(string left, string? right)
    {
        Assert.True(SystemFirewallRuleMapper.SameAddressScope(left, right));
    }

    [Theory]
    [InlineData("*", "LocalSubnet")]
    [InlineData("10.0.0.0-10.255.255.255", "10.0.0.0/9")]
    [InlineData("LocalSubnet", "LocalSubnet,8.8.8.8")]
    public void SameAddressScope_DetectsDifferentScopes(string left, string right)
    {
        Assert.False(SystemFirewallRuleMapper.SameAddressScope(left, right));
    }

    private static bool IsInRanges(string ranges, string address)
    {
        var target = System.Net.IPAddress.Parse(address);
        foreach (var token in ranges.Split(','))
        {
            var parts = token.Split('-');
            var start = System.Net.IPAddress.Parse(parts[0]);
            var end = System.Net.IPAddress.Parse(parts[1]);
            if (start.AddressFamily != target.AddressFamily)
            {
                continue;
            }

            if (Compare(start, target) <= 0 && Compare(target, end) <= 0)
            {
                return true;
            }
        }

        return false;
    }

    private static int Compare(System.Net.IPAddress left, System.Net.IPAddress right)
    {
        byte[] a = left.GetAddressBytes();
        byte[] b = right.GetAddressBytes();
        for (int i = 0; i < a.Length; i++)
        {
            int diff = a[i].CompareTo(b[i]);
            if (diff != 0)
            {
                return diff;
            }
        }

        return 0;
    }

    [Fact]
    public void Mapper_MapsDirectionExplicitly()
    {
        Assert.Equal(NetFwTypeLib.NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_OUT,
            SystemFirewallRuleMapper.ToComDirection(SystemFirewallRuleDirection.Outbound));
    }

    [Fact]
    public void Mapper_MapsActionExplicitly()
    {
        Assert.Equal(NetFwTypeLib.NET_FW_ACTION_.NET_FW_ACTION_ALLOW,
            SystemFirewallRuleMapper.ToComAction(SystemFirewallRuleAction.Allow));
    }

    [Fact]
    public void Mapper_MapsInboundAndBlockForBlockAllTraffic()
    {
        Assert.Equal(NetFwTypeLib.NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_IN,
            SystemFirewallRuleMapper.ToComDirection(SystemFirewallRuleDirection.Inbound));
        Assert.Equal(NetFwTypeLib.NET_FW_ACTION_.NET_FW_ACTION_BLOCK,
            SystemFirewallRuleMapper.ToComAction(SystemFirewallRuleAction.Block));
    }

    [Fact]
    public void HasSameShape_RejectsStaleRulesWithAnotherDirectionActionProtocolOrTarget()
    {
        var definition = FirewallActionsService.BlockAllRuleDefinition(SystemFirewallRuleDirection.Inbound);
        const NetFwTypeLib.NET_FW_RULE_DIRECTION_ In = NetFwTypeLib.NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_IN;
        const NetFwTypeLib.NET_FW_RULE_DIRECTION_ Out = NetFwTypeLib.NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_OUT;
        const NetFwTypeLib.NET_FW_ACTION_ Block = NetFwTypeLib.NET_FW_ACTION_.NET_FW_ACTION_BLOCK;
        const NetFwTypeLib.NET_FW_ACTION_ Allow = NetFwTypeLib.NET_FW_ACTION_.NET_FW_ACTION_ALLOW;

        Assert.True(SystemFirewallRuleMapper.HasSameShape(definition, In, Block, 256, null, null));
        Assert.False(SystemFirewallRuleMapper.HasSameShape(definition, Out, Block, 256, null, null));
        Assert.False(SystemFirewallRuleMapper.HasSameShape(definition, In, Allow, 256, null, null));
        Assert.False(SystemFirewallRuleMapper.HasSameShape(definition, In, Block, 6, null, null));
        Assert.False(SystemFirewallRuleMapper.HasSameShape(definition, In, Block, 256, @"C:\app.exe", null));
        Assert.False(SystemFirewallRuleMapper.HasSameShape(definition, In, Block, 256, null, "Dhcp"));
    }

    [Fact]
    public void Mapper_MapsProtocolExplicitly()
    {
        Assert.Equal(256, SystemFirewallRuleMapper.ToComProtocol(SystemFirewallRuleProtocol.Any));
        Assert.Equal(6, SystemFirewallRuleMapper.ToComProtocol(SystemFirewallRuleProtocol.Tcp));
        Assert.Equal(17, SystemFirewallRuleMapper.ToComProtocol(SystemFirewallRuleProtocol.Udp));
    }

    [Fact]
    public void Mapper_MapsEnabledExplicitly()
    {
        Assert.True(SystemFirewallRuleMapper.ToComEnabled(true));
        Assert.False(SystemFirewallRuleMapper.ToComEnabled(false));
    }

    private sealed class TestableFirewallActionsService(ISystemFirewallRuleBackend systemBackend)
        : FirewallActionsService(
            new UserActivityLogger(), null!, null!, null!, null!, null!,
            new FakeFirewallBackend(FirewallPolicyState.Allow), systemBackend)
    {
        public bool CallManageSystemRule(string ruleName, string description, string applicationName,
            string serviceName, SystemFirewallRuleProtocol protocol, string remotePorts,
            string localPorts, bool enable)
            => ManageSystemRule(ruleName, description, applicationName, serviceName, protocol,
                remotePorts, localPorts, enable);

        public void CallPrepareLockdownPrerequisites(bool enableLockdown)
            => PrepareLockdownPrerequisites(enableLockdown);
    }

    private sealed class FailingPreparationFirewallActionsService(
        IFirewallBackend policyBackend, ISystemFirewallRuleBackend systemBackend)
        : FirewallActionsService(
            new UserActivityLogger(), null!, null!, null!, null!, null!,
            policyBackend, systemBackend)
    {
        public int PrepareCalls { get; private set; }
        public int CompleteCalls { get; private set; }
        public List<LockdownMessage> LockdownMessages { get; } = [];

        protected override void PrepareLockdownPrerequisites(bool enableLockdown)
        {
            PrepareCalls++;
            if (!ManageSystemRule("System Rule", "Description", "svchost.exe", "CryptSvc",
                    SystemFirewallRuleProtocol.Tcp, "80,443", "*", enableLockdown))
            {
                throw new InvalidOperationException("system rule backend failed");
            }
        }

        protected override void CompleteLockdownTransition(bool lockdownEnabled) => CompleteCalls++;

        protected override void ShowLockdownMessage(string text, string caption) =>
            LockdownMessages.Add(new LockdownMessage(text, caption));
    }

    private sealed record LockdownMessage(string Text, string Caption);

    private sealed class FakeSystemFirewallRuleBackend : ISystemFirewallRuleBackend
    {
        public List<SystemFirewallRuleDefinition> EnsureCalls { get; } = [];
        public List<string> RemoveCalls { get; } = [];
        public SystemFirewallRuleOperationResult EnsureResult { get; set; } =
            SystemFirewallRuleOperationResult.Success();
        public SystemFirewallRuleOperationResult RemoveResult { get; set; } =
            SystemFirewallRuleOperationResult.Success();

        public SystemFirewallRuleOperationResult EnsureRule(SystemFirewallRuleDefinition definition)
        {
            EnsureCalls.Add(definition);
            return EnsureResult;
        }

        public SystemFirewallRuleOperationResult RemoveRule(string ruleName)
        {
            RemoveCalls.Add(ruleName);
            return RemoveResult;
        }
    }

    private sealed class FakeFirewallBackend(FirewallPolicyState state) : IFirewallBackend
    {
        public FirewallPolicyState GetDefaultOutboundState() => state;

        public FirewallPolicyOperationResult SetDefaultOutboundAction(FirewallOutboundAction action) =>
            new() { RequestedAction = action, Succeeded = true };
    }
}
