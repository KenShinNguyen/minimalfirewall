using System.Linq;
using Xunit;

namespace MinimalFirewall.Tests;

/// <summary>Popup program details, ported from upstream PR #200.</summary>
public sealed class NotifierDetailsTests
{
    [Fact]
    public void BuildConnectionDetails_ListsPathRemoteAndSkipsBlanks()
    {
        var pending = new PendingConnectionViewModel
        {
            AppPath = @"C:\does-not-exist\app.exe",
            Direction = "Outgoing",
            Protocol = "6",
            RemoteAddress = "203.0.113.7",
            RemotePort = "443",
            ServiceName = ""
        };

        var details = NotifierForm.BuildConnectionDetails(pending);

        Assert.Equal(("Path", pending.AppPath), details[0]);
        Assert.Contains(details, d => d.Label == "Remote" && d.Value.StartsWith("203.0.113.7:443"));
        Assert.DoesNotContain(details, d => d.Label == "Service");
        Assert.DoesNotContain(details, d => d.Label == "Description");
    }

    [Theory]
    [InlineData(NotifierForm.NotifierResult.Allow, true, true)]
    [InlineData(NotifierForm.NotifierResult.AllowLocalNetwork, true, false)]
    [InlineData(NotifierForm.NotifierResult.Allow, false, false)]
    public void TrustPublisher_OnlyForPlainAllow(NotifierForm.NotifierResult result, bool isChecked, bool expected)
    {
        Assert.Equal(expected, NotifierForm.ShouldTrustPublisher(result, isChecked));
    }
}
