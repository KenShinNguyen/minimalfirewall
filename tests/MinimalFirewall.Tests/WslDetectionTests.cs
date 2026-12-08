using Xunit;

namespace MinimalFirewall.Tests;

public sealed class WslDetectionTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void TryResolveInitialValue_WithoutStoredValue_FollowsDetection(bool distributionsRegistered)
    {
        Assert.True(WslDetection.TryResolveInitialValue(null, () => distributionsRegistered, out bool resolved));
        Assert.Equal(distributionsRegistered, resolved);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void TryResolveInitialValue_KeepsTheUsersChoiceWithoutProbing(bool stored)
    {
        int probes = 0;

        Assert.False(WslDetection.TryResolveInitialValue(stored, () => { probes++; return !stored; }, out bool resolved));

        Assert.Equal(stored, resolved);
        Assert.Equal(0, probes);
    }

    [Fact]
    public void TryResolveInitialValue_UnreadableRegistry_LeavesWslSupportOff()
    {
        Assert.True(WslDetection.TryResolveInitialValue(null, () => throw new UnauthorizedAccessException("denied"), out bool resolved));
        Assert.False(resolved);
    }
}
