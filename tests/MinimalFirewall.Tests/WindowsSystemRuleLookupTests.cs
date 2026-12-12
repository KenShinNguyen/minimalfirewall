using System.Runtime.InteropServices;
using MinimalFirewall.Tests.Fakes;
using Xunit;

namespace MinimalFirewall.Tests;

public sealed class WindowsSystemRuleLookupTests
{
    private static readonly SystemFirewallRuleDefinition Definition = new(
        "Test DHCP", "Test only", FirewallActionsService.SvchostPath, "Dhcp",
        SystemFirewallRuleDirection.Outbound, SystemFirewallRuleAction.Allow,
        SystemFirewallRuleProtocol.Udp, "67", "68", Enabled: true);

    [Theory]
    [InlineData("com")]
    [InlineData("access")]
    [InlineData("policy")]
    [InlineData("null")]
    [InlineData("unexpected")]
    public void UnreadableRule_IsUnknownAndNeverMutated(string reason)
    {
        var fake = new InMemoryFirewallBackend();
        var backend = new WindowsSystemFirewallRuleBackend(fake, fake, _ => reason switch
        {
            "com" => throw new COMException("RPC unavailable", unchecked((int)0x800706BA)),
            "access" => throw new UnauthorizedAccessException(),
            "policy" => throw new InvalidOperationException("No firewall policy"),
            "null" => null,
            _ => new object()
        });

        Assert.Equal(SystemFirewallRuleState.Unknown, backend.GetRuleState(Definition));
        Assert.False(backend.EnsureRule(Definition).Succeeded);
        Assert.False(backend.RemoveRule(Definition.Name).Succeeded);
        Assert.Empty(fake.Operations);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ConfirmedAbsentRule_MayBeCreatedButDoesNotNeedDeletion(bool mapped)
    {
        var fake = new InMemoryFirewallBackend();
        object? Missing(string _) => throw (mapped
            ? new FileNotFoundException()
            : (Exception)new COMException("Missing", unchecked((int)0x80070002)));
        var backend = new WindowsSystemFirewallRuleBackend(fake, fake, Missing);

        Assert.Equal(SystemFirewallRuleState.Missing, backend.GetRuleState(Definition));
        Assert.True(backend.RemoveRule(Definition.Name).Succeeded);
        Assert.Empty(fake.Operations);
        Assert.True(backend.EnsureRule(Definition).Succeeded);
        Assert.Equal($"CreateRule:{Definition.Name}", Assert.Single(fake.Operations));
    }
}
