using Xunit;

namespace MinimalFirewall.Tests;

public sealed class LatestRequestGateTests
{
    [Fact]
    public void LatestRequestGate_OnlyTheNewestTicketIsCurrent()
    {
        var gate = new LatestRequestGate();

        int first = gate.Begin();
        Assert.True(gate.IsCurrent(first));

        int second = gate.Begin();

        // The older pass finishing late must see that it is stale.
        Assert.False(gate.IsCurrent(first));
        Assert.True(gate.IsCurrent(second));
    }
}
