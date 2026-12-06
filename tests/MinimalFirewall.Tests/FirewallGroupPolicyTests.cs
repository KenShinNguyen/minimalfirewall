using Xunit;

namespace MinimalFirewall.Tests;

/// <summary>Coverage for the Group Policy override check ported from upstream PR #202.</summary>
public sealed class FirewallGroupPolicyTests
{
    [Theory]
    [InlineData(FirewallOutboundAction.Block)]
    [InlineData(FirewallOutboundAction.Allow)]
    public void NotConfigured_IsNotAnOverride(FirewallOutboundAction requested)
    {
        Assert.Null(FirewallGroupPolicy.DescribeOverride(null, requested));
    }

    [Theory]
    [InlineData(1, FirewallOutboundAction.Block)]
    [InlineData(0, FirewallOutboundAction.Allow)]
    public void PolicyAgreeingWithRequest_IsNotAnOverride(int policyValue, FirewallOutboundAction requested)
    {
        Assert.Null(FirewallGroupPolicy.DescribeOverride(policyValue, requested));
    }

    [Fact]
    public void PolicyForcingAllow_BlocksLockdown()
    {
        string? error = FirewallGroupPolicy.DescribeOverride(0, FirewallOutboundAction.Block);

        Assert.NotNull(error);
        Assert.Contains("Group Policy", error);
        Assert.Contains("Allow", error);
    }

    [Fact]
    public void PolicyForcingBlock_PreventsUnlock()
    {
        string? error = FirewallGroupPolicy.DescribeOverride(1, FirewallOutboundAction.Allow);

        Assert.NotNull(error);
        Assert.Contains("Block", error);
    }

    [Theory]
    [InlineData(7)]
    [InlineData("1")]
    public void UnrecognisedPolicyValue_CannotBeVerified(object policyValue)
    {
        string? error = FirewallGroupPolicy.DescribeOverride(policyValue, FirewallOutboundAction.Block);

        Assert.NotNull(error);
        Assert.Contains("cannot be verified", error);
    }

    [Theory]
    [InlineData(1, "DomainProfile")]
    [InlineData(2, "PrivateProfile")]
    [InlineData(4, "PublicProfile")]
    [InlineData(8, null)]
    public void ProfileKeyNames_MatchTheGroupPolicyLayout(int profile, string? expected)
    {
        Assert.Equal(expected, FirewallGroupPolicy.GetProfileKeyName(profile));
    }

    [Fact]
    public void OverriddenProfile_AppearsInTheLockdownSummary()
    {
        var result = new SetDefaultOutboundActionResult
        {
            RequestedAction = FirewallOutboundAction.Block,
            Profiles =
            [
                new ProfileActionResult { Profile = 1, Succeeded = true },
                new ProfileActionResult
                {
                    Profile = 2,
                    Succeeded = false,
                    Error = FirewallGroupPolicy.DescribeOverride(0, FirewallOutboundAction.Block)
                },
                new ProfileActionResult { Profile = 4, Succeeded = true }
            ],
            RolledBack = true
        };

        Assert.False(result.Succeeded);
        string summary = result.BuildSummary();
        Assert.Contains("Private: FAILED", summary);
        Assert.Contains("Group Policy", summary);
        Assert.Contains("rolled back", summary);
    }
}
