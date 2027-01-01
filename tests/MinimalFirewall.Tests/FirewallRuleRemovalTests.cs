using System.Runtime.InteropServices;
using Xunit;

namespace MinimalFirewall.Tests;

public sealed class FirewallRuleRemovalTests
{
    private static FirewallRuleSnapshot Rule(string name, string path = "app.exe") =>
        new(name, "", true, 2, true, 256, path, "", "*", "*", "*", "*", int.MaxValue,
            MFWConstants.MainRuleGroup, "All", "");

    [Fact]
    public void Retry_RepeatsAChangeThatCollidedWithAnotherWriter()
    {
        int calls = 0;
        int waits = 0;

        FirewallRuleRemoval.Retry(() =>
        {
            if (++calls < 3) throw new COMException("already exists", FirewallRuleRemoval.AlreadyExists);
        }, _ => waits++);

        Assert.Equal(3, calls);
        Assert.Equal(2, waits);
    }

    [Theory]
    [InlineData(unchecked((int)0x800700B7), FirewallRuleRemoval.MaxAttempts)]
    [InlineData(unchecked((int)0x80070005), 1)]
    public void Retry_ReportsACollisionThatLastsAndAnyOtherErrorAtOnce(int hresult, int expectedCalls)
    {
        int calls = 0;

        var error = Assert.Throws<COMException>(() => FirewallRuleRemoval.Retry(() =>
        {
            calls++;
            throw new COMException("failed", hresult);
        }, _ => { }));

        Assert.Equal(hresult, error.HResult);
        Assert.Equal(expectedCalls, calls);
    }

    [Fact]
    public void FindRestored_FindsDeletedRulesUnderEitherNameOnly()
    {
        FirewallRuleSnapshot[] live =
        [
            Rule("Same name", "other.exe"),
            Rule("MFW-Delete-1"),
            Rule("Same name"),
            Rule("Unrelated")
        ];

        Assert.Equal([1, 2], FirewallRuleRemoval.FindRestored(live, ["MFW-Delete-1"], [Rule("Same name")], [live[0], live[3]]));
    }

    [Fact]
    public void FindRestored_LeavesTheIdenticalCopyThatWasKept()
    {
        var copy = Rule("Duplicate");

        Assert.Empty(FirewallRuleRemoval.FindRestored([copy], [], [copy], [copy]));
        Assert.Equal([1], FirewallRuleRemoval.FindRestored([copy, copy], [], [copy], [copy]));
    }
}
