using Xunit;

namespace MinimalFirewall.Tests;

public sealed class KernelIcmpEventFilterTests
{
    [Theory]
    [InlineData("System", "58", true)]
    [InlineData("System", "1", true)]
    [InlineData("system", "ICMPv6", true)]
    [InlineData("System", "6", false)]
    [InlineData("System", "17", false)]
    [InlineData(@"\device\harddiskvolume3\windows\system32\ping.exe", "58", false)]
    [InlineData("", "58", false)]
    [InlineData(null, null, false)]
    public void IsKernelIcmpEvent_MatchesOnlySystemIcmp(string? appPath, string? protocol, bool expected)
    {
        Assert.Equal(expected, FirewallEventListenerService.IsKernelIcmpEvent(appPath, protocol));
    }
}
