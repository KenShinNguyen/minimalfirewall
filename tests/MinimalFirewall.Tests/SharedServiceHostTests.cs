using Xunit;

namespace MinimalFirewall.Tests;

public sealed class SharedServiceHostTests
{
    private const string Shared = "Appinfo, BITS, gpsvc, IKEEXT, iphlpsvc, LanmanServer, Schedule, Themes, UsoSvc";

    [Fact]
    public void SplitServices_HandlesCommasSpacesAndDuplicates()
    {
        Assert.Equal(new[] { "BITS", "UsoSvc" }, SharedServiceHost.SplitServices(" BITS, UsoSvc ,bits "));
        Assert.Empty(SharedServiceHost.SplitServices(""));
        Assert.Empty(SharedServiceHost.SplitServices(null));
    }

    [Fact]
    public void SharedHost_WithoutAChoice_GetsNoRules()
    {
        // One "Allow" used to open every service in the process.
        var pending = new PendingConnectionViewModel { ServiceName = Shared };

        Assert.True(SharedServiceHost.HostsSeveralServices(pending));
        Assert.Empty(SharedServiceHost.ServicesForDecision(pending));
    }

    [Fact]
    public void SharedHost_AfterAChoice_GetsRulesForThoseServicesOnly()
    {
        var pending = new PendingConnectionViewModel { ServiceName = Shared };

        Assert.True(SharedServiceHost.ApplyChoice(pending, new[] { "BITS", "UsoSvc" }));

        Assert.Equal(new[] { "BITS", "UsoSvc" }, SharedServiceHost.ServicesForDecision(pending));
        Assert.True(pending.ServicesConfirmed);
    }

    [Fact]
    public void EmptyChoice_IsRejectedAndChangesNothing()
    {
        var pending = new PendingConnectionViewModel { ServiceName = Shared };

        Assert.False(SharedServiceHost.ApplyChoice(pending, Array.Empty<string>()));

        Assert.Equal(Shared, pending.ServiceName);
        Assert.False(pending.ServicesConfirmed);
    }

    [Fact]
    public void IgnoredServiceRule_OffersTheAccountEvenForOneService()
    {
        var pending = new PendingConnectionViewModel { ServiceName = "BITS", ServiceRuleIgnored = true };

        Assert.Equal(new[] { SharedServiceHost.AccountChoice, "BITS" }, SharedServiceHost.Choices(pending));
        Assert.Empty(SharedServiceHost.Choices(pending, offerAccount: false));
        Assert.True(SharedServiceHost.ApplyChoice(pending, new[] { SharedServiceHost.AccountChoice }));
        Assert.True(pending.AccountChosen);
        Assert.False(pending.ServicesConfirmed);
        Assert.Equal("BITS", pending.ServiceName);

        // A later choice replaces it.
        Assert.True(SharedServiceHost.ApplyChoice(pending, new[] { "BITS" }));
        Assert.False(pending.AccountChosen);
        Assert.True(pending.ServicesConfirmed);
        Assert.Empty(SharedServiceHost.Choices(new PendingConnectionViewModel { ServiceName = "BITS" }));
    }

    [Fact]
    public void SingleServiceHost_NeedsNoChoice()
    {
        var pending = new PendingConnectionViewModel { ServiceName = "Dnscache" };

        Assert.False(SharedServiceHost.HostsSeveralServices(pending));
        Assert.Equal(new[] { "Dnscache" }, SharedServiceHost.ServicesForDecision(pending));
    }

    [Theory]
    [InlineData("")]
    [InlineData("Unknown Service")]
    public void UnknownServices_AreNotOfferedAsChoices(string services)
    {
        // The placeholder used to be split into two services, "Unknown" and "Service".
        var pending = new PendingConnectionViewModel { AppPath = SvchostPath, ServiceName = services };

        Assert.Empty(SharedServiceHost.SplitServices(services));
        Assert.False(SharedServiceHost.HostsSeveralServices(pending));
        Assert.True(SharedServiceHost.HasUnknownServices(pending));
        Assert.False(SharedServiceHost.HasUnknownServices(new PendingConnectionViewModel { AppPath = SvchostPath, ServiceName = "Dnscache" }));
        Assert.False(SharedServiceHost.HasUnknownServices(new PendingConnectionViewModel { AppPath = "app.exe" }));
    }

    private const string SvchostPath = @"C:\Windows\System32\svchost.exe";

    [Theory]
    [InlineData("")]
    [InlineData("Unknown Service")]
    [InlineData(Shared)]
    public void AutomaticRules_ForSvchost_NeedOneKnownService(string services)
    {
        // A wildcard match used to create a rule for every service in the host, or for all of svchost.
        Assert.Empty(SharedServiceHost.ServicesForAutomaticRule(SvchostPath, services));
    }

    [Fact]
    public void AutomaticRules_ForSvchost_UseTheSingleServiceOrTheUsersChoice()
    {
        Assert.Equal(new[] { "Dnscache" }, SharedServiceHost.ServicesForAutomaticRule(SvchostPath, "Dnscache"));
        Assert.Equal(new[] { "BITS", "UsoSvc" }, SharedServiceHost.ServicesForAutomaticRule(SvchostPath, "BITS, UsoSvc", servicesConfirmed: true));
    }

    [Fact]
    public void AutomaticRules_ForOtherPrograms_AreUnchanged()
    {
        Assert.Empty(SharedServiceHost.ServicesForAutomaticRule(@"C:\Apps\app.exe", ""));
        Assert.True(SharedServiceHost.IsServiceHost(@"%SystemRoot%\System32\SVCHOST.EXE"));
        Assert.False(SharedServiceHost.IsServiceHost(@"C:\Apps\svchost.exe.bak"));
    }
}
