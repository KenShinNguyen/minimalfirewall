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
        Assert.Contains("catch { $mutexStateKnown = $false }", script);
        string checkedReadback = "if (@(Get-GrantRules).Count -ne 0) { exit 0 }";
        Assert.Contains(checkedReadback, script);
        Assert.True(script.IndexOf(checkedReadback, StringComparison.Ordinal) <
            script.IndexOf(".DeleteTask(", StringComparison.Ordinal));
        Assert.Contains("if ([DateTime]::UtcNow.Ticks -lt ", script);
        Assert.DoesNotContain("-ExecutionPolicy Bypass", args);
    }

    [Fact]
    public void ExactDeleteTransaction_PreservesGrantIdentityAndAllowAllCategory()
    {
        Guid grantId = Guid.NewGuid();
        string prefix = TemporaryGrantExpiryDefinition.AllowAllRulePrefix;
        string description = TemporaryGrantExpiryDefinition.Marker(grantId);
        var original = new FirewallRuleSnapshot(
            prefix + "Outbound" + TemporaryGrantExpiryDefinition.NameSuffix(grantId),
            description, true, 2, true, 256, "", "", "*", "*", "*", "*",
            0x7FFFFFFF, MFWConstants.MainRuleGroup, "All", "");

        var first = TemporaryGrantExpiryDefinition.DeletionTransactionIdentity(original, Guid.NewGuid());
        var second = TemporaryGrantExpiryDefinition.DeletionTransactionIdentity(original, Guid.NewGuid());
        Assert.True(first.IsTemporaryGrant);
        Assert.True(second.IsTemporaryGrant);
        Assert.NotEqual(first.Name, second.Name);
        Assert.StartsWith(prefix, first.Name);
        Assert.EndsWith(TemporaryGrantExpiryDefinition.NameSuffix(grantId), first.Name);
        Assert.True(TemporaryGrantExpiryDefinition.HasMatchingIdentity(first.Name, description));

        var app = original with { Name = TemporaryGrantExpiryDefinition.RulePrefix + "app" + TemporaryGrantExpiryDefinition.NameSuffix(grantId) };
        var appTransaction = TemporaryGrantExpiryDefinition.DeletionTransactionIdentity(app, Guid.NewGuid());
        Assert.True(appTransaction.IsTemporaryGrant);
        Assert.StartsWith(TemporaryGrantExpiryDefinition.RulePrefix, appTransaction.Name);
        Assert.False(appTransaction.Name.StartsWith(prefix, StringComparison.Ordinal));
        Assert.True(TemporaryGrantExpiryDefinition.HasMatchingIdentity(appTransaction.Name, description));

        // Unrelated transactions must not be labeled as owned temporary grants.
        foreach (var unrelated in new[]
        {
            original with { IsAllow = false },
            original with { Grouping = "other" },
            original with { Description = TemporaryGrantExpiryDefinition.Marker(Guid.NewGuid()) },
            original with { Name = "Ordinary rule " + TemporaryGrantExpiryDefinition.NameSuffix(grantId) }
        })
        {
            var transaction = TemporaryGrantExpiryDefinition.DeletionTransactionIdentity(unrelated, Guid.NewGuid());
            Assert.False(transaction.IsTemporaryGrant);
            Assert.StartsWith("MFW-Delete-", transaction.Name);
            Assert.False(TemporaryGrantExpiryDefinition.HasMatchingIdentity(transaction.Name, description));
        }
    }

    [Fact]
    public void LegacyRecovery_MatchesOnlyOriginalShapesAndTransactionNamesRemainRecognizable()
    {
        Guid originalId = Guid.NewGuid();
        string prefix = TemporaryGrantExpiryDefinition.RulePrefix;
        var app = new FirewallRuleSnapshot($"{prefix}test - Outgoing - {originalId:D}",
            "Temporarily allowed by Minimal Firewall.", true, 2, true, 256,
            @"C:\Apps\test.exe", "", "*", "*", "*", "*", int.MaxValue,
            MFWConstants.MainRuleGroup, "All", "");
        var service = app with
        {
            Name = $"{prefix}Dnscache - Out - {originalId:D} - UDP",
            Description = "", ServiceName = "Dnscache", Protocol = 17,
            ApplicationName = @"C:\Windows\System32\svchost.exe"
        };
        var endpoint = service with
        {
            Name = $"{prefix}svchost - Out - {originalId:D}",
            Description = "Limited to one remote address because the Windows service was unknown.",
            ServiceName = "", RemoteAddresses = "192.0.2.7"
        };
        var allowAll = app with
        {
            Name = TemporaryGrantExpiryDefinition.AllowAllRulePrefix + originalId.ToString("N"),
            Description = "Temporarily allows all outbound traffic.", ApplicationName = ""
        };
        foreach (var legacy in new[] { app, service, endpoint, allowAll })
        {
            Assert.True(TemporaryGrantExpiryDefinition.IsOwnedRule(legacy));
            var renamed = TemporaryGrantExpiryDefinition.DeletionTransactionIdentity(legacy, Guid.NewGuid());
            Assert.NotEqual(legacy.Name, renamed.Name);
            Assert.False(renamed.IsTemporaryGrant); // Keep legacy rollback; no independent task existed.
            Assert.True(TemporaryGrantExpiryDefinition.IsOwnedRule(legacy with { Name = renamed.Name }));
        }

        foreach (var unrelated in new[]
        {
            app with { Name = prefix + "not-a-guid" },
            app with { Name = $"{prefix}other - Outgoing - {originalId:D}" },
            app with { Name = $"{prefix}test - Incoming - {originalId:D}" },
            app with { Grouping = "other" },
            app with { IsAllow = false },
            app with { LocalAppPackageId = "S-1-15-2-1" },
            service with { Name = $"{prefix}OtherSvc - Out - {originalId:D} - UDP" },
            service with { Protocol = 6 },
            endpoint with { RemoteAddresses = "*" },
            allowAll with { ApplicationName = app.ApplicationName },
            allowAll with { Direction = 1 }
        })
        {
            Assert.False(TemporaryGrantExpiryDefinition.IsOwnedRule(unrelated));
            Assert.StartsWith("MFW-Delete-", TemporaryGrantExpiryDefinition.DeletionTransactionIdentity(unrelated, Guid.NewGuid()).Name);
        }
    }
}
