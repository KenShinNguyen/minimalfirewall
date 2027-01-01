using System;
using System.Net;
using MinimalFirewall.TypedObjects;
using Xunit;

namespace MinimalFirewall.Tests;

/// <summary>
/// Regression coverage for upstream issue #141 / PR #201: a popup is suppressed only when
/// an enabled rule provably covers the blocked connection.
/// </summary>
public sealed class BlockedConnectionRuleMatcherTests
{
    private const string GamePath = @"C:\Games\Game\game.exe";
    private const int ActiveProfile = BlockedConnectionRuleMatcher.ProfilePrivate;

    private static AdvancedRuleViewModel Rule(Action<AdvancedRuleViewModel>? configure = null)
    {
        var rule = new AdvancedRuleViewModel
        {
            Name = "Game - Allow",
            Status = "Allow",
            IsEnabled = true,
            Direction = Directions.Outgoing,
            ApplicationName = PathResolver.NormalizePath(GamePath),
            ServiceName = string.Empty,
            Protocol = 256,
            LocalPorts = "*",
            RemotePorts = "*",
            LocalAddresses = "*",
            RemoteAddresses = "*",
            Profiles = "All",
            InterfaceTypes = "All",
            IcmpTypesAndCodes = string.Empty,
            Grouping = "Game" + MFWConstants.MfwRuleSuffix
        };
        configure?.Invoke(rule);
        return rule;
    }

    private static PendingConnectionViewModel Event(Action<PendingConnectionViewModel>? configure = null)
    {
        var pending = new PendingConnectionViewModel
        {
            AppPath = GamePath,
            Direction = "Outgoing",
            Protocol = "6",
            LocalAddress = "192.168.1.10",
            LocalPort = "50000",
            RemoteAddress = "203.0.113.7",
            RemotePort = "443"
        };
        configure?.Invoke(pending);
        return pending;
    }

    private static MfwRuleStatus Evaluate(
        PendingConnectionViewModel pending,
        AdvancedRuleViewModel?[] rules,
        int activeProfiles = ActiveProfile,
        Func<IPAddress, bool>? isOnLocalSubnet = null)
        => BlockedConnectionRuleMatcher.Evaluate(
            rules,
            pending,
            () => activeProfiles,
            isOnLocalSubnet ?? (_ => false));

    [Fact]
    public void UnrestrictedAllowRule_SuppressesPopup()
    {
        Assert.Equal(MfwRuleStatus.MfwAllow, Evaluate(Event(), rules: [Rule()]));
    }

    [Fact]
    public void PackageSpecificRuleCannotBeProvenByExecutablePathAlone()
    {
        var scoped = Rule(r => r.LocalAppPackageId = "S-1-15-2-123");
        Assert.Equal(MfwRuleStatus.None, Evaluate(Event(), rules: [scoped]));
    }

    [Fact]
    public void MatchingBlockRule_WinsOverAllowRule()
    {
        var block = Rule(r => r.Status = "Block");

        Assert.Equal(MfwRuleStatus.MfwBlock, Evaluate(Event(), rules: [Rule(), block]));
    }

    [Fact]
    public void DisabledRule_DoesNotSuppressPopup()
    {
        Assert.Equal(MfwRuleStatus.None, Evaluate(Event(), rules: [Rule(r => r.IsEnabled = false)]));
    }

    [Fact]
    public void OtherDirection_DoesNotMatch()
    {
        Assert.Equal(MfwRuleStatus.None, Evaluate(Event(), rules: [Rule(r => r.Direction = Directions.Incoming)]));
    }

    [Fact]
    public void OtherApplication_DoesNotMatch()
    {
        var rule = Rule(r => r.ApplicationName = PathResolver.NormalizePath(@"C:\Other\other.exe"));

        Assert.Equal(MfwRuleStatus.None, Evaluate(Event(), rules: [rule]));
    }

    [Theory]
    [InlineData(6, MfwRuleStatus.MfwAllow)]
    [InlineData(256, MfwRuleStatus.MfwAllow)]
    [InlineData(17, MfwRuleStatus.None)]
    public void Protocol_MustMatchOrBeAny(int ruleProtocol, MfwRuleStatus expected)
    {
        Assert.Equal(expected, Evaluate(Event(), rules: [Rule(r => r.Protocol = ruleProtocol)]));
    }

    [Theory]
    [InlineData("443", MfwRuleStatus.MfwAllow)]
    [InlineData("80, 443", MfwRuleStatus.MfwAllow)]
    [InlineData("400-500", MfwRuleStatus.MfwAllow)]
    [InlineData("80", MfwRuleStatus.None)]
    [InlineData("RPC", MfwRuleStatus.None)]
    public void RemotePorts_MustCoverEventPort(string remotePorts, MfwRuleStatus expected)
    {
        Assert.Equal(expected, Evaluate(Event(), rules: [Rule(r => r.RemotePorts = remotePorts)]));
    }

    [Fact]
    public void RestrictedPort_WithoutEventPort_IsNotProven()
    {
        var pending = Event(p => p.RemotePort = string.Empty);

        Assert.Equal(MfwRuleStatus.None, Evaluate(pending, rules: [Rule(r => r.RemotePorts = "443")]));
    }

    [Fact]
    public void PortRestrictions_AreIgnoredForNonTcpUdpProtocols()
    {
        var pending = Event(p => { p.Protocol = "47"; p.RemotePort = string.Empty; });

        Assert.Equal(MfwRuleStatus.MfwAllow, Evaluate(pending, rules: [Rule(r => r.RemotePorts = "443")]));
    }

    [Fact]
    public void LocalPorts_MustCoverEventLocalPort()
    {
        Assert.Equal(MfwRuleStatus.None, Evaluate(Event(), rules: [Rule(r => r.LocalPorts = "60000")]));
        Assert.Equal(MfwRuleStatus.MfwAllow, Evaluate(Event(), rules: [Rule(r => r.LocalPorts = "49152-65535")]));
    }

    [Theory]
    [InlineData("203.0.113.7", MfwRuleStatus.MfwAllow)]
    [InlineData("203.0.113.0/24", MfwRuleStatus.MfwAllow)]
    [InlineData("203.0.113.1-203.0.113.10", MfwRuleStatus.MfwAllow)]
    [InlineData("198.51.100.0/24", MfwRuleStatus.None)]
    [InlineData("Internet", MfwRuleStatus.None)]
    public void RemoteAddresses_MustCoverEventAddress(string remoteAddresses, MfwRuleStatus expected)
    {
        Assert.Equal(expected, Evaluate(Event(), rules: [Rule(r => r.RemoteAddresses = remoteAddresses)]));
    }

    [Fact]
    public void LocalSubnet_IsProvenOnlyForMinimalFirewallRules()
    {
        var pending = Event(p => p.RemoteAddress = "192.168.1.20");
        var mfwRule = Rule(r => r.RemoteAddresses = "LocalSubnet");
        var foreignRule = Rule(r => { r.RemoteAddresses = "LocalSubnet"; r.Grouping = "Some Vendor"; });

        Assert.Equal(MfwRuleStatus.MfwAllow, Evaluate(pending, isOnLocalSubnet: _ => true, rules: [mfwRule]));
        Assert.Equal(MfwRuleStatus.None, Evaluate(pending, isOnLocalSubnet: _ => false, rules: [mfwRule]));
        Assert.Equal(MfwRuleStatus.None, Evaluate(pending, isOnLocalSubnet: _ => true, rules: [foreignRule]));
    }

    [Theory]
    [InlineData("All", ActiveProfile, MfwRuleStatus.MfwAllow)]
    [InlineData("Private", BlockedConnectionRuleMatcher.ProfilePrivate, MfwRuleStatus.MfwAllow)]
    [InlineData("Domain, Private", BlockedConnectionRuleMatcher.ProfilePrivate, MfwRuleStatus.MfwAllow)]
    [InlineData("Public", BlockedConnectionRuleMatcher.ProfilePrivate, MfwRuleStatus.None)]
    [InlineData("Private", BlockedConnectionRuleMatcher.ProfilePrivate | BlockedConnectionRuleMatcher.ProfileDomain, MfwRuleStatus.None)]
    [InlineData("Private", 0, MfwRuleStatus.None)]
    public void ProfileSpecificRule_MustCoverEveryActiveProfile(
        string profiles,
        int activeProfiles,
        MfwRuleStatus expected)
    {
        Assert.Equal(expected, Evaluate(Event(), activeProfiles: activeProfiles, rules: [Rule(r => r.Profiles = profiles)]));
    }

    [Fact]
    public void ActiveProfiles_AreReadOnlyForProfileSpecificCandidates()
    {
        int reads = 0;
        var rules = new[] { Rule(), Rule(r => r.Profiles = "Private"), Rule(r => r.Profiles = "Private") };

        BlockedConnectionRuleMatcher.Evaluate(rules, Event(), () => { reads++; return ActiveProfile; }, _ => false);
        Assert.Equal(1, reads);

        reads = 0;
        BlockedConnectionRuleMatcher.Evaluate([Rule()], Event(), () => { reads++; return ActiveProfile; }, _ => false);
        Assert.Equal(0, reads);
    }

    [Fact]
    public void InterfaceRestrictedRule_IsNotProven()
    {
        Assert.Equal(MfwRuleStatus.None, Evaluate(Event(), rules: [Rule(r => r.InterfaceTypes = "Wireless")]));
    }

    [Fact]
    public void IcmpTypeRestrictedRule_IsNotProvenForIcmpEvents()
    {
        var pending = Event(p => p.Protocol = "1");

        Assert.Equal(MfwRuleStatus.None, Evaluate(pending, rules: [Rule(r => r.IcmpTypesAndCodes = "8:*")]));
        Assert.Equal(MfwRuleStatus.MfwAllow, Evaluate(pending, rules: [Rule()]));
    }

    [Fact]
    public void ServiceRule_MatchesOnlyTheEventService()
    {
        var pending = Event(p => { p.AppPath = @"C:\Windows\System32\svchost.exe"; p.ServiceName = "Dnscache"; });
        var matching = Rule(r => { r.ApplicationName = string.Empty; r.ServiceName = "Dnscache"; });
        var other = Rule(r => { r.ApplicationName = string.Empty; r.ServiceName = "wuauserv"; });

        // Windows blocked it anyway, so the rule for the service did not apply.
        Assert.Equal(MfwRuleStatus.ServiceAllowIgnored, Evaluate(pending, rules: [matching]));
        Assert.Equal(MfwRuleStatus.None, Evaluate(pending, rules: [other]));
        matching.Status = "Block";
        Assert.Equal(MfwRuleStatus.MfwBlock, Evaluate(pending, rules: [matching]));
    }

    [Theory]
    [InlineData("Allow", "443", MfwRuleStatus.MfwAllow)]
    [InlineData("Block", "443", MfwRuleStatus.MfwBlock)]
    [InlineData("Allow", "80", MfwRuleStatus.ServiceAllowIgnored)]
    public void AccountRule_AnswersOnlyForServicesThatHaveAnIgnoredRule(string status, string ports, MfwRuleStatus expected)
    {
        const string svchost = @"C:\Windows\System32\svchost.exe";
        var pending = Event(p => { p.AppPath = svchost; p.ServiceName = "BITS"; });
        var service = Rule(r => { r.ApplicationName = string.Empty; r.ServiceName = "BITS"; });
        var account = Rule(r =>
        {
            r.ApplicationName = PathResolver.NormalizePath(svchost);
            r.Status = status;
            r.RemotePorts = ports;
            r.LocalUser = "D:(A;;CC;;;S-1-5-21-1-2-3-1001)";
        });

        Assert.Equal(expected, Evaluate(pending, rules: [account, service]));
        // A service without a rule may run as the system, which the account rule does not cover.
        Assert.Equal(MfwRuleStatus.None, Evaluate(pending, rules: [account]));
    }

    [Fact]
    public void UnknownService_IsNotTreatedAsAServiceName()
    {
        Assert.Null(BlockedConnectionRuleMatcher.GetEventServices("Unknown Service"));
        Assert.Null(BlockedConnectionRuleMatcher.GetEventServices("  "));
        Assert.Equal(2, BlockedConnectionRuleMatcher.GetEventServices("Dnscache, wuauserv")!.Count);
    }

    [Fact]
    public void RuleWithoutAppOrService_IsNotAttributedToTheApplication()
    {
        var rule = Rule(r => { r.ApplicationName = "*"; r.ServiceName = string.Empty; });

        Assert.Equal(MfwRuleStatus.None, Evaluate(Event(), rules: [rule]));
    }

    [Theory]
    [InlineData("", "6")]
    [InlineData("Sideways", "6")]
    [InlineData("Outgoing", "")]
    [InlineData("Outgoing", "300")]
    public void InvalidDirectionOrProtocol_LeavesPopupEligible(string direction, string protocol)
    {
        var pending = Event(p => { p.Direction = direction; p.Protocol = protocol; });

        Assert.Equal(MfwRuleStatus.None, Evaluate(pending, rules: [Rule()]));
    }

    [Fact]
    public void NullRules_AreIgnored()
    {
        Assert.Equal(MfwRuleStatus.MfwAllow, Evaluate(Event(), rules: [null, Rule()]));
    }

    [Theory]
    [InlineData("192.168.1.10", "192.168.1.200", 24, true)]
    [InlineData("192.168.1.10", "192.168.2.200", 24, false)]
    [InlineData("10.0.0.1", "10.0.0.130", 25, false)]
    [InlineData("10.0.0.1", "10.0.0.100", 25, true)]
    [InlineData("fe80::1", "fe80::2", 64, true)]
    [InlineData("192.168.1.10", "fe80::2", 24, false)]
    [InlineData("192.168.1.10", "192.168.1.10", 40, false)]
    public void PrefixMatches_ComparesNetworkBits(string first, string second, int prefix, bool expected)
    {
        Assert.Equal(
            expected,
            BlockedConnectionRuleMatcher.PrefixMatches(IPAddress.Parse(first), IPAddress.Parse(second), prefix));
    }

    [Fact]
    public void IsOnLocalSubnet_TreatsLoopbackAsLocal()
    {
        Assert.True(BlockedConnectionRuleMatcher.IsOnLocalSubnet(IPAddress.Loopback));
    }
}
