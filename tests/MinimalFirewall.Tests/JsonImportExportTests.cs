using System;
using System.IO;
using System.Text.Json;
using System.Threading.Tasks;
using MinimalFirewall.Tests.Fakes;
using MinimalFirewall.TypedObjects;
using Xunit;

namespace MinimalFirewall.Tests;

public sealed class JsonImportExportTests
{
    [Fact]
    public void ExportContainer_RoundTrip_PreservesAdvancedAndWildcardRules()
    {
        var source = new ExportContainer
        {
            ExportDate = new DateTime(2026, 11, 24, 12, 0, 0, DateTimeKind.Utc),
            AdvancedRules =
            [
                new AdvancedRuleViewModel
                {
                    Name = "MFW - Client",
                    IsEnabled = true,
                    Direction = Directions.Outgoing,
                    Protocol = 6,
                    ApplicationName = @"%ProgramFiles%\Client\client.exe",
                    Profiles = "All",
                    LocalPorts = "*",
                    RemotePorts = "*",
                    LocalAddresses = "*",
                    RemoteAddresses = "*",
                    Grouping = "Demo Group - MFW"
                }
            ],
            WildcardRules =
            [
                new WildcardRule
                {
                    FolderPath = @"%ProgramFiles%\Client\*",
                    ExeName = "client?.exe",
                    Action = "Allow Outbound"
                }
            ]
        };

        string json = JsonSerializer.Serialize(source, ExportContainerJsonContext.Default.ExportContainer);
        var roundTrip = JsonSerializer.Deserialize(json, ExportContainerJsonContext.Default.ExportContainer);

        Assert.NotNull(roundTrip);
        Assert.Equal(source.ExportDate, roundTrip!.ExportDate);
        Assert.Equal(source.AdvancedRules[0].ApplicationName, roundTrip.AdvancedRules[0].ApplicationName);
        Assert.Equal(source.WildcardRules[0].FolderPath, roundTrip.WildcardRules[0].FolderPath);
        Assert.Equal(source.WildcardRules[0].ExeName, roundTrip.WildcardRules[0].ExeName);
    }

    [Fact]
    public void Import_MalformedJson_ReturnsCleanFailureWithoutEnqueueing()
    {
        var backend = new InMemoryFirewallBackend();
        using var wildcard = CreateWildcardService();
        using var actions = CreateActionsService(backend, wildcard);
        using var queue = new BackgroundFirewallTaskService(
            actions,
            new UserActivityLogger(),
            wildcard,
            CreateDataService(backend, wildcard));

        actions.BackgroundTaskService = queue;

        bool accepted = actions.EnqueueImportTasks("{", replace: false, out int advancedCount, out int wildcardCount);

        Assert.False(accepted);
        Assert.Equal(0, advancedCount);
        Assert.Equal(0, wildcardCount);
    }

    [Fact]
    public async Task Import_ValidPayload_QueuesAdvancedAndWildcardEntries()
    {
        var backend = new InMemoryFirewallBackend();
        using var wildcard = CreateWildcardService();
        using var actions = CreateActionsService(backend, wildcard);
        using var queue = new BackgroundFirewallTaskService(
            actions,
            new UserActivityLogger(),
            wildcard,
            CreateDataService(backend, wildcard));

        actions.BackgroundTaskService = queue;

        var payload = new ExportContainer
        {
            ExportDate = DateTime.UtcNow,
            AdvancedRules =
            [
                new AdvancedRuleViewModel
                {
                    Name = "Imported Client",
                    IsEnabled = true,
                    Direction = Directions.Outgoing,
                    Protocol = 6,
                    ApplicationName = typeof(JsonImportExportTests).Assembly.Location,
                    Profiles = "All",
                    LocalPorts = "*",
                    RemotePorts = "*",
                    LocalAddresses = "*",
                    RemoteAddresses = "*",
                    Grouping = "Imported Group - MFW"
                }
            ],
            WildcardRules =
            [
                new WildcardRule
                {
                    FolderPath = @"C:\WindowsApps\Imported\*",
                    ExeName = "*.exe",
                    Action = "Allow Outbound"
                }
            ]
        };

        string json = JsonSerializer.Serialize(payload, ExportContainerJsonContext.Default.ExportContainer);

        bool accepted = actions.EnqueueImportTasks(json, replace: false, out int advancedCount, out int wildcardCount);
        Assert.True(accepted);
        Assert.Equal(1, advancedCount);
        Assert.Equal(1, wildcardCount);

        await queue.WhenIdleAsync();

        Assert.Contains(backend.Rules, rule => rule.Name == "MFW - Imported Client");
        Assert.Single(wildcard.GetRules());
    }

    [Fact]
    public void Import_ReplaceWithInvalidRule_RejectsWholeBatchBeforeEnqueueingDeleteAll()
    {
        var backend = new InMemoryFirewallBackend();
        using var wildcard = CreateWildcardService();
        using var actions = CreateActionsService(backend, wildcard);
        using var queue = new BackgroundFirewallTaskService(
            actions,
            new UserActivityLogger(),
            wildcard,
            CreateDataService(backend, wildcard));

        actions.BackgroundTaskService = queue;

        var payload = new ExportContainer
        {
            AdvancedRules =
            [
                new AdvancedRuleViewModel
                {
                    Name = "Valid first rule",
                    Status = "Allow",
                    Direction = Directions.Outgoing,
                    Protocol = 6
                }
            ],
            WildcardRules =
            [
                new WildcardRule
                {
                    FolderPath = string.Empty,
                    ExeName = "*.exe",
                    Action = "Allow Outbound"
                }
            ]
        };
        string json = JsonSerializer.Serialize(
            payload,
            ExportContainerJsonContext.Default.ExportContainer);

        bool accepted = actions.EnqueueImportTasks(
            json,
            replace: true,
            out int advancedCount,
            out int wildcardCount);

        Assert.False(accepted);
        Assert.Equal(0, advancedCount);
        Assert.Equal(0, wildcardCount);
        Assert.Empty(backend.Operations);
        Assert.Empty(wildcard.GetRules());
    }

    [Fact]
    public void Import_UnknownExtraProperties_IsIgnoredForForwardCompatibility()
    {
        const string json = """
        {
          "ExportDate": "2026-11-24T12:00:00Z",
          "AdvancedRules": [],
          "WildcardRules": [],
          "FutureProperty": "ignored"
        }
        """;

        var payload = JsonSerializer.Deserialize(json, ExportContainerJsonContext.Default.ExportContainer);

        Assert.NotNull(payload);
        Assert.Empty(payload!.AdvancedRules);
        Assert.Empty(payload.WildcardRules);
    }

    [Fact]
    public void Import_NullCollections_InitializesEmptyLists()
    {
        const string json = """
        {
          "ExportDate": "2026-11-24T12:00:00Z",
          "AdvancedRules": null,
          "WildcardRules": null
        }
        """;

        var payload = JsonSerializer.Deserialize(json, ExportContainerJsonContext.Default.ExportContainer);

        Assert.NotNull(payload);
        Assert.Empty(payload!.AdvancedRules);
        Assert.Empty(payload.WildcardRules);
    }

    [Theory]
    [InlineData("System")]
    [InlineData("system")]
    public void ExportContainer_KernelRule_RoundTripsAsTheKernelName(string kernelName)
    {
        // 2.8.7 exported the kernel as "%ProgramFiles%\MinimalFirewall\System".
        string exported = PathResolver.ConvertToEnvironmentPath(PathResolver.NormalizePath(kernelName));
        Assert.Equal("System", exported);

        var source = new ExportContainer
        {
            AdvancedRules = [new AdvancedRuleViewModel { Name = "MFW - Kernel", ApplicationName = exported }]
        };

        string json = JsonSerializer.Serialize(source, ExportContainerJsonContext.Default.ExportContainer);
        var roundTrip = JsonSerializer.Deserialize(json, ExportContainerJsonContext.Default.ExportContainer);

        Assert.NotNull(roundTrip);
        Assert.Equal("System", PathResolver.ConvertFromEnvironmentPath(roundTrip!.AdvancedRules[0].ApplicationName));
    }

    [Fact]
    public async Task ExportThenImport_KernelRule_IsRecreatedWithApplicationNameSystem()
    {
        var sourceBackend = new InMemoryFirewallBackend();
        sourceBackend.Seed(new FirewallRuleSnapshot(
            "MFW - Core Networking - IPv6", "", true, (int)Directions.Outgoing, true, 41, "System", "",
            "*", "*", "*", "*", 0x7FFFFFFF, MFWConstants.MainRuleGroup, "All", ""));
        var disabled = new FirewallRuleSnapshot(
            "MFW - Disabled DNS", "", false, (int)Directions.Outgoing, false, 17, "", "Dnscache",
            "*", "53", "*", "*", 2, MFWConstants.MainRuleGroup, "Wireless", "");
        sourceBackend.Seed(disabled, disabled with
        {
            Name = "Unrelated Windows group",
            Grouping = "Core Networking",
            IsEnabled = true
        });
        using var sourceWildcard = CreateWildcardService();
        string storage = Path.Combine(Path.GetTempPath(), $"mfw-json-kernel-{Guid.NewGuid():N}");
        Directory.CreateDirectory(storage);
        string json;
        try
        {
            var sourceData = new FirewallDataService(
                sourceWildcard,
                new UwpService(Path.Combine(storage, "uwp_apps.json")),
                new RuleTimestampService(Path.Combine(storage, "timestamps.json")),
                sourceBackend);
            using var sourceActions = new FirewallActionsService(
                new UserActivityLogger(),
                null!,
                null!,
                null!,
                sourceWildcard,
                sourceData,
                sourceBackend,
                sourceBackend,
                sourceBackend,
                sourceBackend,
                sourceBackend);

            json = await sourceActions.ExportAllMfwRulesAsync();
        }
        finally
        {
            Directory.Delete(storage, recursive: true);
        }

        var exported = JsonSerializer.Deserialize(json, ExportContainerJsonContext.Default.ExportContainer);
        Assert.NotNull(exported);
        Assert.Equal(2, exported!.AdvancedRules.Count);
        Assert.DoesNotContain(exported.AdvancedRules, rule => rule.Name == "Unrelated Windows group");
        var exportedRule = Assert.Single(exported.AdvancedRules, rule => rule.Name == "MFW - Core Networking - IPv6");
        Assert.Equal("System", exportedRule.ApplicationName);

        var targetBackend = new InMemoryFirewallBackend();
        using var targetWildcard = CreateWildcardService();
        using var targetActions = CreateActionsService(targetBackend, targetWildcard);
        using var queue = new BackgroundFirewallTaskService(
            targetActions,
            new UserActivityLogger(),
            targetWildcard,
            CreateDataService(targetBackend, targetWildcard));
        targetActions.BackgroundTaskService = queue;

        bool accepted = targetActions.EnqueueImportTasks(json, replace: false, out int advancedCount, out _);
        Assert.True(accepted);
        Assert.Equal(2, advancedCount);

        await queue.WhenIdleAsync();

        var restoredDisabled = Assert.Single(targetBackend.Rules, rule => rule.Name == disabled.Name);
        Assert.False(restoredDisabled.IsEnabled);
        Assert.False(restoredDisabled.IsAllow);
        Assert.Equal(disabled.ServiceName, restoredDisabled.ServiceName);
        Assert.Equal(disabled.RemotePorts, restoredDisabled.RemotePorts);
        Assert.Equal(disabled.Profiles, restoredDisabled.Profiles);
        Assert.Equal(disabled.InterfaceTypes, restoredDisabled.InterfaceTypes);
        var imported = Assert.Single(targetBackend.Rules, rule => rule.Name == "MFW - Core Networking - IPv6");
        Assert.Equal("System", imported.ApplicationName);
        Assert.Equal(41, imported.Protocol);
    }

    [Fact]
    public async Task Export_PartialSnapshot_DoesNotReplaceExistingBackup()
    {
        var backend = new InMemoryFirewallBackend
        {
            SnapshotFailures = [new FirewallRuleOperationFailure("unreadable", new IOException("partial"))]
        };
        using var wildcard = CreateWildcardService();
        using var actions = CreateActionsService(backend, wildcard);
        var path = Path.Combine(Path.GetTempPath(), $"mfw-backup-{Guid.NewGuid():N}.json");
        try
        {
            await File.WriteAllTextAsync(path, "known good", TestContext.Current.CancellationToken);
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                new FirewallConfigTransferCoordinator().ExportAsync(path, actions.ExportAllMfwRulesAsync, TestContext.Current.CancellationToken));
            Assert.Equal("known good", await File.ReadAllTextAsync(path, TestContext.Current.CancellationToken));
        }
        finally
        {
            File.Delete(path);
        }
    }

    private static AdvancedRuleViewModel ImportRule(string name, string path = "") => new()
    {
        Name = name, ApplicationName = path, Grouping = MFWConstants.MainRuleGroup,
        Status = "Block", IsEnabled = true, Direction = Directions.Outgoing, Protocol = 6
    };

    private static string ImportJson(params AdvancedRuleViewModel[] rules) =>
        JsonSerializer.Serialize(new ExportContainer { AdvancedRules = [.. rules] }, ExportContainerJsonContext.Default.ExportContainer);

    private static FirewallRuleSnapshot OldRule(string name = "MFW - Old", string? grouping = null) =>
        new(name, "original", true, (int)Directions.Outgoing, false, 6, "", "", "*", "*", "*", "*",
            int.MaxValue, grouping ?? MFWConstants.MainRuleGroup, "All", "");

    [Fact]
    public async Task Replace_MissingProgram_RejectsBeforeMutationAndDoesNotClaimSuccess()
    {
        var backend = new InMemoryFirewallBackend();
        var original = OldRule();
        backend.Seed(original);
        using var wild = CreateWildcardService();
        using var actions = CreateActionsService(backend, wild);
        using var queue = new BackgroundFirewallTaskService(actions, new UserActivityLogger(), wild, CreateDataService(backend, wild));
        actions.BackgroundTaskService = queue;
        var missing = Path.Combine("%TEMP%", Guid.NewGuid().ToString("N"), "moved.exe");
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            actions.ImportRulesAsync(ImportJson(ImportRule("Good"), ImportRule("Bad", missing)), true));
        Assert.Contains("not found", error.Message);
        Assert.Empty(backend.Operations);
        Assert.Equal(original, Assert.Single(backend.Rules));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Import_FailedSecondCreation_RollsBackOnlyItsOwnRules(bool replace)
    {
        var backend = new InMemoryFirewallBackend { FailImportName = "MFW - Fail" };
        var old = OldRule();
        var foreign = OldRule("MFW - New", "Other owner");
        backend.Seed(old, foreign);
        using var wild = CreateWildcardService();
        wild.AddRule(new WildcardRule { FolderPath = @"C:\existing", ExeName = "*.exe", Action = "Block Outbound" });
        using var actions = CreateActionsService(backend, wild);
        using var queue = new BackgroundFirewallTaskService(actions, new UserActivityLogger(), wild, CreateDataService(backend, wild));
        actions.BackgroundTaskService = queue;
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            actions.ImportRulesAsync(ImportJson(ImportRule("New"), ImportRule("Fail")), replace));
        Assert.Contains("Original rules are intact", error.Message);
        Assert.Equal(new[] { old, foreign }, backend.Rules.ToArray());
        Assert.Single(wild.GetRules());
    }

    private static AdvancedRuleViewModel StoreRule() => new()
    {
        Name = "MFW - Store", Description = MFWConstants.UwpDescriptionPrefix + "Contoso_123", Type = RuleType.UWP,
        Grouping = MFWConstants.MainRuleGroup, Status = "Allow", IsEnabled = true, Direction = Directions.Outgoing, Protocol = 256
    };

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Import_BackupWithStoreRule_RestoresTheRestAndKeepsTheLiveStoreRule(bool replace)
    {
        var backend = new InMemoryFirewallBackend();
        var original = OldRule();
        var liveStore = OldRule("MFW - Live store") with { Description = MFWConstants.UwpDescriptionPrefix + "Contoso_123" };
        backend.Seed(original, liveStore);
        using var wild = CreateWildcardService();
        using var actions = CreateActionsService(backend, wild);
        using var queue = new BackgroundFirewallTaskService(actions, new UserActivityLogger(), wild, CreateDataService(backend, wild));
        actions.BackgroundTaskService = queue;

        await actions.ImportRulesAsync(ImportJson(StoreRule(), ImportRule("New")), replace);

        Assert.Contains(liveStore, backend.Rules);
        Assert.Contains(backend.Rules, rule => rule.Name == "MFW - New");
        Assert.DoesNotContain(backend.Rules, rule => rule.Name == "MFW - Store");
        Assert.Equal(!replace, backend.Rules.Contains(original));
    }

    [Fact]
    public async Task Replace_BackupWithOnlyStoreRules_DoesNotDeleteCurrentRules()
    {
        var backend = new InMemoryFirewallBackend();
        var original = OldRule();
        backend.Seed(original);
        using var wild = CreateWildcardService();
        using var actions = CreateActionsService(backend, wild);
        using var queue = new BackgroundFirewallTaskService(actions, new UserActivityLogger(), wild, CreateDataService(backend, wild));
        actions.BackgroundTaskService = queue;

        await Assert.ThrowsAsync<InvalidOperationException>(() => actions.ImportRulesAsync(ImportJson(StoreRule()), true));

        Assert.Equal(original, Assert.Single(backend.Rules));
        Assert.Empty(backend.Operations);
    }

    [Fact]
    public async Task Replace_PostDeleteReadFailure_KeepsStagedPolicyWithoutClaimingSuccess()
    {
        var backend = new InMemoryFirewallBackend { FailReadAfterDeletion = true };
        backend.Seed(OldRule());
        using var wild = CreateWildcardService();
        using var actions = CreateActionsService(backend, wild);
        using var queue = new BackgroundFirewallTaskService(actions, new UserActivityLogger(), wild, CreateDataService(backend, wild));
        actions.BackgroundTaskService = queue;
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            actions.ImportRulesAsync(ImportJson(ImportRule("New")), true));
        Assert.Contains("verification failed", error.Message);
        Assert.Equal("MFW - New", Assert.Single(backend.Rules).Name);
    }

    [Fact]
    public async Task Replace_PartialExactDeleteFailure_PreservesStagedRules()
    {
        var backend = new InMemoryFirewallBackend { PartialExactDeletion = true };
        backend.Seed(OldRule("MFW - Old A"), OldRule("MFW - Old B"));
        using var wild = CreateWildcardService();
        using var actions = CreateActionsService(backend, wild);
        using var queue = new BackgroundFirewallTaskService(actions, new UserActivityLogger(), wild, CreateDataService(backend, wild));
        actions.BackgroundTaskService = queue;
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            actions.ImportRulesAsync(ImportJson(ImportRule("New")), true));
        Assert.Contains("Rollback incomplete", error.Message);
        Assert.Contains(backend.Rules, r => r.Name == "MFW - New");
        Assert.Contains(backend.Rules, r => r.Name == "MFW - Old B");
    }

    [Fact]
    public async Task Replace_ReportsRollbackFailureInsteadOfSuccess()
    {
        var backend = new InMemoryFirewallBackend { FailImportName = "MFW - Fail", FailExactDeletion = true };
        backend.Seed(OldRule());
        using var wild = CreateWildcardService();
        using var actions = CreateActionsService(backend, wild);
        using var queue = new BackgroundFirewallTaskService(actions, new UserActivityLogger(), wild, CreateDataService(backend, wild));
        actions.BackgroundTaskService = queue;
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            actions.ImportRulesAsync(ImportJson(ImportRule("New"), ImportRule("Fail")), true));
        Assert.Contains("Rollback incomplete", error.Message);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Import_SuccessVerifiesStateAndLeavesProtectedRulesUntouched(bool replace)
    {
        var backend = new InMemoryFirewallBackend();
        var original = OldRule();
        var foreign = OldRule("MFW - Shared name", "Core Networking");
        var temporary = OldRule(FirewallActionsService.TemporaryRulePrefix + "example");
        var systemRule = OldRule(FirewallActionsService.SystemRulePrefix + "DHCP Client");
        backend.Seed(original, foreign, temporary, systemRule);
        using var wild = CreateWildcardService();
        using var actions = CreateActionsService(backend, wild);
        using var queue = new BackgroundFirewallTaskService(actions, new UserActivityLogger(), wild, CreateDataService(backend, wild));
        actions.BackgroundTaskService = queue;
        await actions.ImportRulesAsync(ImportJson(ImportRule("New", "System")), replace);
        Assert.Equal(!replace, backend.Rules.Contains(original));
        Assert.Contains(foreign, backend.Rules);
        Assert.Contains(temporary, backend.Rules);
        Assert.Contains(systemRule, backend.Rules);
        Assert.Contains(backend.Rules, r => r.Name == "MFW - New" && r.ApplicationName == "System");
    }

    private static WildcardRuleService CreateWildcardService()
        => new(Path.Combine(Path.GetTempPath(), $"mfw-json-wild-{Guid.NewGuid():N}.json"));

    private static FirewallActionsService CreateActionsService(
        InMemoryFirewallBackend backend,
        WildcardRuleService wildcard)
        => new(
            new UserActivityLogger(),
            null!,
            null!,
            null!,
            wildcard,
            CreateDataService(backend, wildcard),
            backend,
            backend,
            backend,
            backend,
            backend);

    private static FirewallDataService CreateDataService(
        InMemoryFirewallBackend backend,
        WildcardRuleService wildcard)
        => new(wildcard, null!, null!, backend);
}
