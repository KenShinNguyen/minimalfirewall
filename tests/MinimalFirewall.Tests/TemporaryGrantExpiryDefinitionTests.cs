using System.IO;
using Xunit;

namespace MinimalFirewall.Tests;

public sealed class TemporaryGrantExpiryDefinitionTests
{
    [Fact]
    public void ExpiryTask_UsesTrustedPowerShellAndAnExactGrantFilter()
    {
        var id = Guid.NewGuid();
        var deadline = new DateTime(2026, 12, 28, 8, 10, 11, 123, DateTimeKind.Utc);
        var task = System.Xml.Linq.XDocument.Parse(TemporaryGrantExpiryDefinition.BuildTaskXml(id, deadline));
        System.Xml.Linq.XNamespace ns = "http://schemas.microsoft.com/windows/2004/02/mit/task";
        Assert.Equal("2026-12-28T08:10:12Z", task.Descendants(ns + "StartBoundary").Single().Value);
        Assert.Equal("PT1M", task.Descendants(ns + "Interval").Single().Value);
        Assert.Equal("true", task.Descendants(ns + "StartWhenAvailable").Single().Value);
        Assert.Single(task.Descendants(ns + "BootTrigger"));
        Assert.Equal(Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe"), task.Descendants(ns + "Command").Single().Value);
        var args = task.Descendants(ns + "Arguments").Single().Value;
        var script = System.Text.Encoding.Unicode.GetString(Convert.FromBase64String(args.Split(' ')[^1]));
        Assert.Contains("$_.Description -eq '" + TemporaryGrantExpiryDefinition.Marker(id) + "'", script);
        Assert.Contains("$_.DisplayName.EndsWith('" + TemporaryGrantExpiryDefinition.NameSuffix(id) + "')", script);
        Assert.True(TemporaryGrantExpiryDefinition.HasMatchingIdentity("MFW - Temp Allow - app" + TemporaryGrantExpiryDefinition.NameSuffix(id), TemporaryGrantExpiryDefinition.Marker(id)));
        Assert.False(TemporaryGrantExpiryDefinition.HasMatchingIdentity("MFW - Temp Allow - app" + TemporaryGrantExpiryDefinition.NameSuffix(Guid.NewGuid()), TemporaryGrantExpiryDefinition.Marker(id)));
        Assert.Contains("$_.Action -eq 'Allow'", script);
        Assert.Contains("$_.Group -eq '" + MFWConstants.MainRuleGroup + "'", script);
        Assert.Contains("Remove-NetFirewallRule -InputObject $rules", script);
        Assert.Contains("if ([DateTime]::UtcNow.Ticks -lt ", script);
        Assert.DoesNotContain("-ExecutionPolicy Bypass", args);
    }
}
