using System;
using System.IO;
using System.Linq;
using MinimalFirewall.Tests.Fakes;
using MinimalFirewall.TypedObjects;
using Xunit;

namespace MinimalFirewall.Tests;

/// <summary>Coverage for "Allow Local Network Only", ported from upstream PR #190.</summary>
public sealed class LocalNetworkAllowTests
{
    private const string AppPath = @"C:\Program Files\WindowsApps\Contoso.App\app.exe";

    [Theory]
    [InlineData("AllowLocalNetwork", "LocalSubnet")]
    [InlineData("Allow", "*")]
    [InlineData("Block", "*")]
    [InlineData(null, "*")]
    public void RemoteAddressesForDecision_RestrictsOnlyTheLocalNetworkDecision(string? decision, string expected)
    {
        Assert.Equal(expected, FirewallActionsService.RemoteAddressesForDecision(decision));
    }

    [Theory]
    [InlineData("AllowLocalNetwork", false)]
    [InlineData("Allow", true)]
    public void PublisherTrust_IsNeverAppliedToALocalNetworkOnlyDecision(string decision, bool expected)
    {
        Assert.Equal(expected, FirewallActionsService.AllowsPublisherTrust(decision));
    }

    [Fact]
    public void NotifierDecisionName_MatchesTheServiceDecision()
    {
        // MainForm passes NotifierResult.ToString() as the decision.
        Assert.Equal(
            FirewallActionsService.LocalNetworkAllowDecision,
            NotifierForm.NotifierResult.AllowLocalNetwork.ToString());
    }

    [Theory]
    [InlineData(NotifierForm.NotifierResult.Allow, true, true)]
    [InlineData(NotifierForm.NotifierResult.Allow, false, false)]
    [InlineData(NotifierForm.NotifierResult.AllowLocalNetwork, true, false)]
    public void Popup_TrustsThePublisherOnlyForAFullAllow(
        NotifierForm.NotifierResult result,
        bool checkboxChecked,
        bool expected)
    {
        Assert.Equal(expected, NotifierForm.ShouldTrustPublisher(result, checkboxChecked));
    }

    [Fact]
    public void ApplyApplicationRuleChange_WithLocalSubnet_CreatesARuleLimitedToTheLocalNetwork()
    {
        var backend = new InMemoryFirewallBackend();
        using var service = CreateService(backend);

        service.ApplyApplicationRuleChange([AppPath], "Allow (Outgoing)", remoteAddresses: "LocalSubnet");

        var rule = Assert.Single(backend.Rules);
        Assert.True(rule.IsAllow);
        Assert.Equal(Directions.Outgoing, (Directions)rule.Direction);
        Assert.Equal("LocalSubnet", rule.RemoteAddresses);
    }

    [Fact]
    public void ApplyApplicationRuleChange_Default_StillAllowsEveryRemoteAddress()
    {
        var backend = new InMemoryFirewallBackend();
        using var service = CreateService(backend);

        service.ApplyApplicationRuleChange([AppPath], "Allow (Outgoing)");

        Assert.Equal("*", Assert.Single(backend.Rules).RemoteAddresses);
    }

    [Fact]
    public void LocalNetworkRule_DoesNotSuppressThePopupForAnInternetConnection()
    {
        // With #201, a later Internet connection from the same app must still prompt.
        var rule = new AdvancedRuleViewModel
        {
            Name = "MFW - app - Outbound",
            Status = "Allow",
            IsEnabled = true,
            Direction = Directions.Outgoing,
            ApplicationName = PathResolver.NormalizePath(AppPath),
            Protocol = 256,
            LocalPorts = "*",
            RemotePorts = "*",
            LocalAddresses = "*",
            RemoteAddresses = "LocalSubnet",
            Profiles = "All",
            InterfaceTypes = "All",
            Grouping = MFWConstants.MainRuleGroup
        };
        var internet = new PendingConnectionViewModel
        {
            AppPath = AppPath,
            Direction = "Outgoing",
            Protocol = "6",
            RemoteAddress = "203.0.113.7",
            RemotePort = "443"
        };
        var lan = new PendingConnectionViewModel
        {
            AppPath = AppPath,
            Direction = "Outgoing",
            Protocol = "6",
            RemoteAddress = "192.168.1.20",
            RemotePort = "445"
        };

        Assert.Equal(
            MfwRuleStatus.None,
            BlockedConnectionRuleMatcher.Evaluate([rule], internet, () => 2, ip => ip.ToString().StartsWith("192.168.1.")));
        Assert.Equal(
            MfwRuleStatus.MfwAllow,
            BlockedConnectionRuleMatcher.Evaluate([rule], lan, () => 2, ip => ip.ToString().StartsWith("192.168.1.")));
    }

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
