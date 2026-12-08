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
    public void SingleServiceHost_NeedsNoChoice()
    {
        var pending = new PendingConnectionViewModel { ServiceName = "Dnscache" };

        Assert.False(SharedServiceHost.HostsSeveralServices(pending));
        Assert.Equal(new[] { "Dnscache" }, SharedServiceHost.ServicesForDecision(pending));
    }
}
