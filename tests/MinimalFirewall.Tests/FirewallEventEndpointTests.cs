using Xunit;

namespace MinimalFirewall.Tests;

public sealed class FirewallEventEndpointTests
{
    [Fact]
    public void Outbound_LocalIsSourceAndRemoteIsDestination()
    {
        var endpoints = FirewallEventListenerService.DeriveEndpoints(
            "Outgoing", "192.168.1.10", "50000", "203.0.113.7", "443", "", "");

        Assert.Equal("192.168.1.10", endpoints.LocalAddress);
        Assert.Equal("50000", endpoints.LocalPort);
        Assert.Equal("203.0.113.7", endpoints.RemoteAddress);
        Assert.Equal("443", endpoints.RemotePort);
    }

    [Fact]
    public void Inbound_LocalIsDestinationAndRemoteIsSource()
    {
        var endpoints = FirewallEventListenerService.DeriveEndpoints(
            "Incoming", "203.0.113.7", "51515", "192.168.1.10", "3389", "", "");

        Assert.Equal("192.168.1.10", endpoints.LocalAddress);
        Assert.Equal("3389", endpoints.LocalPort);
        Assert.Equal("203.0.113.7", endpoints.RemoteAddress);
        Assert.Equal("51515", endpoints.RemotePort);
    }

    [Fact]
    public void LegacyRemoteFields_AreUsedOnlyWhenOfficialFieldsAreMissing()
    {
        var missing = FirewallEventListenerService.DeriveEndpoints(
            "Outgoing", "192.168.1.10", "50000", "", "", "198.51.100.1", "8080");
        var present = FirewallEventListenerService.DeriveEndpoints(
            "Outgoing", "192.168.1.10", "50000", "203.0.113.7", "443", "198.51.100.1", "8080");

        Assert.Equal("198.51.100.1", missing.RemoteAddress);
        Assert.Equal("8080", missing.RemotePort);
        Assert.Equal("203.0.113.7", present.RemoteAddress);
        Assert.Equal("443", present.RemotePort);
    }
}
