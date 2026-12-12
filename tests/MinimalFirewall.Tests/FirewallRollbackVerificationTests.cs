using System.Runtime.InteropServices;
using Xunit;

namespace MinimalFirewall.Tests;

public sealed class FirewallRollbackVerificationTests
{
    private static ProfileActionResult[] Previous() =>
    [
        new() { Profile = 1, PreviousAction = FirewallOutboundAction.Allow },
        new() { Profile = 2, PreviousAction = FirewallOutboundAction.Allow },
        new() { Profile = 4, PreviousAction = FirewallOutboundAction.Allow }
    ];

    [Fact]
    public void AllProfilesMustMatchPreviousPolicy()
    {
        var profiles = Previous();
        Assert.True(FirewallRollbackVerification.MatchesPrevious(
            profiles, _ => FirewallOutboundAction.Allow, _ => null));
        Assert.False(FirewallRollbackVerification.MatchesPrevious(
            profiles, p => p == 2 ? FirewallOutboundAction.Block : FirewallOutboundAction.Allow, _ => null));
        Assert.False(FirewallRollbackVerification.MatchesPrevious(
            profiles, _ => FirewallOutboundAction.Allow, p => p == 4 ? 1 : null));
    }

    [Fact]
    public void MissingOrUnverifiedProfileCannotConfirmRollback()
    {
        var profiles = Previous();
        Assert.False(FirewallRollbackVerification.MatchesPrevious(
            profiles[..2], _ => FirewallOutboundAction.Allow, _ => null));
        Assert.False(FirewallRollbackVerification.MatchesPrevious(
            profiles, _ => throw new COMException("Read failed"), _ => null));
        Assert.False(FirewallRollbackVerification.MatchesPrevious(
            profiles, _ => FirewallOutboundAction.Allow, _ => throw new UnauthorizedAccessException()));
        profiles[2] = new ProfileActionResult { Profile = 4 };
        Assert.False(FirewallRollbackVerification.MatchesPrevious(
            profiles, _ => FirewallOutboundAction.Allow, _ => null));
    }

    [Fact]
    public void MixedProfileBaselineIsComparedPerProfile()
    {
        var profiles = Previous();
        profiles[1] = new ProfileActionResult { Profile = 2, PreviousAction = FirewallOutboundAction.Block };
        Assert.True(FirewallRollbackVerification.MatchesPrevious(
            profiles, p => p == 2 ? FirewallOutboundAction.Block : FirewallOutboundAction.Allow, _ => null));
        Assert.False(FirewallRollbackVerification.MatchesPrevious(
            profiles, _ => FirewallOutboundAction.Allow, _ => null));
    }
}
