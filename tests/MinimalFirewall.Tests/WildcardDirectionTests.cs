using Xunit;

namespace MinimalFirewall.Tests;

/// <summary>Opening a wildcard rule for editing must keep its direction.</summary>
public sealed class WildcardDirectionTests
{
    [Theory]
    [InlineData("Allow (Outbound)", "Outbound")]
    [InlineData("Allow (Inbound)", "Inbound")]
    [InlineData("Allow (All)", "All")]
    [InlineData("Block (Outbound)", "Outbound")]
    [InlineData("Block (Inbound)", "Inbound")]
    [InlineData("Block (All)", "All")]
    [InlineData("", "Outbound")]
    [InlineData(null, "Outbound")]
    public void DirectionLabelFor_ReadsTheSavedDirection(string? action, string expected)
    {
        Assert.Equal(expected, WildcardCreatorForm.DirectionLabelFor(action));
    }
}
