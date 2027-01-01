using System.Runtime.InteropServices;
using MinimalFirewall.TypedObjects;
using NetFwTypeLib;
using Xunit;

namespace MinimalFirewall.Tests;

/// <summary>
/// Runs against the real Windows Firewall and Task Scheduler, which the in-memory backend cannot
/// stand in for. Needs administrator rights and adds rules for a program that does not exist, so it
/// is skipped unless MFW_REAL_FIREWALL_TESTS=1 (set by CI on its disposable Windows machine).
/// </summary>
public sealed class RealWindowsFirewallTests
{
    // The cleanup task repeats every minute; leave room for a slow runner.
    private static readonly TimeSpan CleanupTimeout = TimeSpan.FromMinutes(4);

    private readonly WindowsFirewallRuleQueryBackend _query = new();
    private readonly WindowsFirewallRuleLifecycleBackend _lifecycle = new();
    private readonly WindowsFirewallRuleCreationBackend _creation = new();

    private static void RequireOptIn() => Assert.SkipUnless(
        Environment.GetEnvironmentVariable("MFW_REAL_FIREWALL_TESTS") == "1",
        "Changes the real Windows Firewall. Set MFW_REAL_FIREWALL_TESTS=1 on a disposable machine.");

    /// <summary>
    /// The app's own timer plays no part here: this is the case where the app was closed, and only
    /// the scheduled task can end the allowance.
    /// </summary>
    [Fact]
    public async Task TemporaryAllow_IsRevokedByTheScheduledTaskWithoutTheApp()
    {
        RequireOptIn();
        Guid expiring = Guid.NewGuid();
        Guid overdue = Guid.NewGuid();
        Guid active = Guid.NewGuid();
        string permanentName = $"MFW - Real firewall test - {Guid.NewGuid():N}";
        DateTime expiry = DateTime.UtcNow.AddSeconds(20);
        try
        {
            Create(permanentName, "Permanent rule of the same group");
            Grant(active, DateTime.UtcNow.AddHours(1));
            Grant(expiring, expiry);
            Assert.True(DateTime.UtcNow < expiry, "Setup took longer than the allowance.");
            Assert.Single(Rules(), rule => rule.Name == RuleName(expiring));
            Assert.True(TaskExists(expiring));

            // As after a computer was off: the deadline and the settling time have both passed.
            Grant(overdue, DateTime.UtcNow.AddMinutes(-10));

            await WaitUntilAsync(() => Rules().All(rule => rule.Name != RuleName(expiring)), "The expired allowance is still there.");
            Assert.True(DateTime.UtcNow >= expiry, "The allowance was removed before its time.");

            await WaitUntilAsync(() => Rules().All(rule => rule.Name != RuleName(overdue)), "The overdue allowance is still there.");
            await WaitUntilAsync(() => !TaskExists(overdue), "The cleanup task did not remove itself.");

            // Only the expired grants may be touched.
            Assert.Single(Rules(), rule => rule.Name == RuleName(active));
            Assert.Single(Rules(), rule => rule.Name == permanentName);
            Assert.True(TaskExists(active));
        }
        finally
        {
            _lifecycle.DeleteByName([RuleName(expiring), RuleName(overdue), RuleName(active), permanentName]);
            DeleteTask(expiring);
            DeleteTask(overdue);
            DeleteTask(active);
        }
    }

    [Fact]
    public void AccountLimit_IsStoredByWindowsAndNeverDropped()
    {
        RequireOptIn();
        string name = $"MFW - Real firewall test - {Guid.NewGuid():N}";
        string account = SignedInUser.GetFirewallCondition();
        var definition = new FirewallRuleCreationDefinition(
            name, "account", true, MFWConstants.MainRuleGroup, 6,
            FirewallRuleCreationAction.Allow, FirewallRuleCreationDirection.Outgoing, "",
            @"C:\MinimalFirewall-test\does-not-exist.exe", "*", "80,443", "*", "*", "", FirewallRuleCreationProfile.All, "All", account);
        try
        {
            var created = _creation.CreateImportRule(definition);
            Assert.True(created.Succeeded, created.Error);
            Assert.True(_creation.CreateRule(definition).Succeeded);

            var stored = Assert.Single(Rules(), rule => rule.Name == name);
            Assert.Equal(account, stored.LocalUser);
            Assert.Equal(created.AppliedRule, stored);

            Assert.False(_creation.CreateRule(definition with { Description = "invalid account", LocalUser = "not an account" }).Succeeded);
            Assert.Single(Rules(), rule => rule.Name == name);
        }
        finally
        {
            _lifecycle.DeleteByName([name]);
        }
    }

    [Fact]
    public void Replacement_SwapsTheRuleAndKeepsTheOriginalWhenWindowsRefusesTheNewOne()
    {
        RequireOptIn();
        string name = $"MFW - Real firewall test - {Guid.NewGuid():N}";
        try
        {
            Create(name, "original");
            var original = Assert.Single(Rules(), rule => rule.Name == name);
            var replacement = new VerifiedRuleReplacement(_query, _lifecycle, _creation);

            var refused = FirewallDataService.CreateAdvancedRuleViewModel(original);
            refused.RemoteAddresses = "not an address";
            var error = Assert.Throws<InvalidOperationException>(() => replacement.Apply([original], refused));
            Assert.Contains("original rules were kept", error.Message);
            Assert.Equal(original, Assert.Single(Rules(), rule => rule.Name == name));

            // Same name, so both versions exist side by side for a moment.
            var updated = FirewallDataService.CreateAdvancedRuleViewModel(original);
            updated.Status = "Block";
            updated.Protocol = 6;
            updated.RemotePorts = "443,8000-8010";
            updated.RemoteAddresses = "203.0.113.7,198.51.100.0/24";
            replacement.Apply([original], updated);

            var stored = Assert.Single(Rules(), rule => rule.Name == name);
            Assert.False(stored.IsAllow);
            Assert.Equal("443,8000-8010", stored.RemotePorts);
            Assert.Contains("203.0.113.7", stored.RemoteAddresses);
            Assert.Contains("198.51.100.0", stored.RemoteAddresses);
        }
        finally
        {
            _lifecycle.DeleteByName([name]);
        }
    }

    /// <summary>Windows deletes rules by name only, and lets any number of rules share one.</summary>
    [Fact]
    public void Deletion_KeepsOtherRulesWithTheSameName()
    {
        RequireOptIn();
        string name = $"MFW - Real firewall test - {Guid.NewGuid():N}";
        string path = $@"C:\MinimalFirewall-test\{Guid.NewGuid():N}.exe";
        try
        {
            Create(name, "keep, added first");
            Create(name, "delete exactly");
            Create(name, "delete by path", path);
            Create(name, "delete by description");
            Create(name, "keep, added last");
            string[] Descriptions() => [.. Rules().Where(rule => rule.Name == name).Select(rule => rule.Description).Order()];

            var exact = _lifecycle.DeleteExactRules([Assert.Single(Rules(), rule => rule.Name == name && rule.Description == "delete exactly")]);
            Assert.True(exact.Succeeded, exact.Error);
            Assert.Equal(["delete by description", "delete by path", "keep, added first", "keep, added last"], Descriptions());

            var byPath = _lifecycle.DeleteByPath([path]);
            Assert.True(byPath.Succeeded, byPath.Error);
            Assert.Equal(["delete by description", "keep, added first", "keep, added last"], Descriptions());

            var byDescription = _lifecycle.DeleteByDescription("delete by description");
            Assert.True(byDescription.Succeeded, byDescription.Error);
            Assert.Equal(["keep, added first", "keep, added last"], Descriptions());
        }
        finally
        {
            _lifecycle.DeleteByName([name, name, name, name, name]);
        }
    }

    /// <summary>
    /// Another program that saves the same rules at the same time makes Windows refuse a change with
    /// 0x800700B7 and brings deleted rules back.
    /// </summary>
    [Fact]
    public async Task Deletion_CopesWithAnotherProgramWritingToTheSameRules()
    {
        RequireOptIn();
        string id = Guid.NewGuid().ToString("N");
        string path = $@"C:\MinimalFirewall-test\{id}.exe";
        try
        {
            for (int index = 0; index < 3; index++) Create($"MFW - Real firewall test - {id} - {index}", "contended", path);
            var targets = Rules().Where(rule => rule.Description == "contended").ToList();
            Assert.Equal(3, targets.Count);

            using var ready = new ManualResetEventSlim();
            var writer = Task.Run(() => RewriteRules(path, ready, TimeSpan.FromMilliseconds(700)), TestContext.Current.CancellationToken);
            ready.Wait(TestContext.Current.CancellationToken);
            var result = _lifecycle.DeleteExactRules(targets);
            int writes = await writer;

            Assert.True(result.Succeeded, result.Error);
            Assert.True(writes > targets.Count, "The other program did not write to the rules.");
            Assert.DoesNotContain(Rules(), rule => rule.Description == "contended");
        }
        finally
        {
            _lifecycle.DeleteByPath([path]);
        }
    }

    /// <summary>
    /// Reads the rules of a program once and then keeps saving them unchanged, like a program that does
    /// not know they are being deleted. Returns the number of writes.
    /// </summary>
    private static int RewriteRules(string path, ManualResetEventSlim ready, TimeSpan duration)
    {
        var policy = (INetFwPolicy2)Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2")!)!;
        var rules = policy.Rules.Cast<INetFwRule2>()
            .Where(rule => string.Equals(rule.ApplicationName, path, StringComparison.OrdinalIgnoreCase)).ToList();
        int writes = 0;
        ready.Set();
        for (var clock = System.Diagnostics.Stopwatch.StartNew(); clock.Elapsed < duration;)
        {
            foreach (var rule in rules)
            {
                writes++;
                try { rule.Enabled = true; }
                catch (COMException) { /* The collision this test is about. */ }
            }
        }

        return writes;
    }

    private static string RuleName(Guid grant) =>
        TemporaryGrantExpiryDefinition.RulePrefix + "Real firewall test" + TemporaryGrantExpiryDefinition.NameSuffix(grant);

    private void Grant(Guid grant, DateTime expiryUtc) =>
        WindowsTemporaryRuleExpiryBackend.ArmAndWrite(grant, expiryUtc,
            () => Create(RuleName(grant), TemporaryGrantExpiryDefinition.Marker(grant)));

    private void Create(string name, string description, string path = @"C:\MinimalFirewall-test\does-not-exist.exe")
    {
        var result = _creation.CreateRule(new FirewallRuleCreationDefinition(
            name, description, true, MFWConstants.MainRuleGroup, ProtocolTypes.Any.Value,
            FirewallRuleCreationAction.Allow, FirewallRuleCreationDirection.Outgoing, "",
            path, "*", "*", "*", "*", "", FirewallRuleCreationProfile.All, "All"));
        Assert.True(result.Succeeded, result.Error);
    }

    private IReadOnlyList<FirewallRuleSnapshot> Rules()
    {
        var result = _query.GetAllRuleSnapshots();
        Assert.True(result.Succeeded, result.Error);
        Assert.Empty(result.RuleFailures);
        return result.Value!;
    }

    private static async Task WaitUntilAsync(Func<bool> condition, string failure)
    {
        DateTime deadline = DateTime.UtcNow + CleanupTimeout;
        while (!condition())
        {
            Assert.True(DateTime.UtcNow < deadline, failure);
            await Task.Delay(TimeSpan.FromSeconds(2), TestContext.Current.CancellationToken);
        }
    }

    private static bool TaskExists(Guid grant) => RunSchtasks("/Query", "/TN", TemporaryGrantExpiryDefinition.TaskName(grant)) == 0;

    private static void DeleteTask(Guid grant)
    {
        if (TaskExists(grant)) RunSchtasks("/Delete", "/F", "/TN", TemporaryGrantExpiryDefinition.TaskName(grant));
    }

    private static int RunSchtasks(params string[] arguments)
    {
        var start = new System.Diagnostics.ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "schtasks.exe"), arguments)
        {
            UseShellExecute = false,
            CreateNoWindow = true
        };
        using var process = System.Diagnostics.Process.Start(start)!;
        process.WaitForExit();
        return process.ExitCode;
    }
}
