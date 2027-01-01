using System.Reflection;
using System.Runtime.InteropServices;
using Xunit;
using MinimalFirewall.TypedObjects;

namespace MinimalFirewall.Tests;

public sealed class FirewallRuleQueryBoundaryTests
{
    // Accepted without the file being there.
    private const string StoreAppPath = @"C:\Program Files\WindowsApps\Contoso.App\app.exe";

    [Theory]
    [InlineData("My Group - MFW", true)]
    [InlineData("Minimal Firewall - MFW", true)]
    [InlineData("Minimal Firewall (Wildcard) - MFW", true)]
    [InlineData("Some Other Group", false)]
    [InlineData("Minimal Firewall", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void IsMfwGroup_MatchesOriginalIsMfwRuleSemantics(string? grouping, bool expected)
    {
        Assert.Equal(expected, MfwRuleGroups.IsMfwGroup(grouping));
    }

    [Theory]
    [InlineData("My Group - MFW", true)]
    [InlineData("Minimal Firewall", true)]
    [InlineData("Minimal Firewall (Wildcard)", true)]
    [InlineData("Some Other Group", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void IsReenableTargetGroup_KeepsLegacyGroupNames(string? grouping, bool expected)
    {
        Assert.Equal(expected, MfwRuleGroups.IsReenableTargetGroup(grouping));
    }

    [Fact]
    public void AdvancedRuleViewModelMapping_AllProfileBitmask_MapsToAll()
    {
        var snapshot = new FirewallRuleSnapshot(
            "All Profiles",
            "",
            true,
            2,
            false,
            256,
            "*",
            "",
            "*",
            "*",
            "*",
            "*",
            0x7FFFFFFF,
            "",
            "All",
            "");

        var viewModel = FirewallDataService.CreateAdvancedRuleViewModel(snapshot);

        Assert.Equal("All", viewModel.Profiles);
        Assert.Equal("Outgoing", viewModel.Direction.ToString());
        Assert.Equal("Block", viewModel.Status);
        Assert.Equal("Any", viewModel.ProtocolName);
    }

    [Fact]
    public void AdvancedRuleViewModelMapping_ConsumesComFreeSnapshot()
    {
        var snapshot = new FirewallRuleSnapshot(
            "Demo Rule",
            "MFW_AutoAllow_Publisher:[Contoso] hidden",
            true,
            1,
            true,
            6,
            @"C:\Apps\demo.exe",
            "DemoService",
            "443",
            "*",
            "10.0.0.1",
            "*",
            0x7FFFFFFF,
            "Demo Group - MFW",
            "All",
            "");

        var viewModel = FirewallDataService.CreateAdvancedRuleViewModel(snapshot);

        Assert.Equal("Demo Rule", viewModel.Name);
        Assert.Equal(string.Empty, viewModel.Description);
        Assert.Equal("Contoso", viewModel.AutoAllowedPublisher);
        Assert.True(viewModel.IsEnabled);
        Assert.Equal("Allow", viewModel.Status);
        Assert.Equal(Directions.Incoming, viewModel.Direction);
        Assert.Equal("TCP", viewModel.ProtocolName);
        Assert.Equal(@"C:\Apps\demo.exe", viewModel.ApplicationName);
        Assert.Equal("DemoService", viewModel.ServiceName);
        Assert.Equal("All", viewModel.Profiles);
        Assert.Equal("All", viewModel.InterfaceTypes);
    }

    [Fact]
    public void ReenableMfwRules_RoutesToQueryBackend()
    {
        var query = new FakeQueryBackend();
        var service = CreateService(new RecordingLogger(), new RecordingLifecycleBackend(), query);

        service.ReenableMfwRules();

        Assert.Equal(1, query.EnableCalls);
    }

    [Fact]
    public void ReenableMfwRules_LogsPerRuleFailuresAndDoesNotThrow()
    {
        var logger = new RecordingLogger();
        var failure = new COMException("rule locked", unchecked((int)0x80070005));
        var query = new FakeQueryBackend
        {
            EnableResult = FirewallRuleQueryResult<int>.Success(
                1, [new FirewallRuleOperationFailure("Rule A", failure)])
        };
        var service = CreateService(logger, new RecordingLifecycleBackend(), query);

        service.ReenableMfwRules();

        var logged = Assert.Single(logger.Exceptions);
        Assert.Same(failure, logged.Exception);
        Assert.Contains("Rule A", logged.Context);
    }

    [Fact]
    public void ReenableMfwRules_BackendFailure_IsLoggedThroughLogException()
    {
        var logger = new RecordingLogger();
        var exception = new UnauthorizedAccessException("denied");
        var query = new FakeQueryBackend
        {
            EnableResult = FirewallRuleQueryResult<int>.Failure("enable failed", exception)
        };
        var service = CreateService(logger, new RecordingLifecycleBackend(), query);

        service.ReenableMfwRules();

        Assert.Same(exception, Assert.Single(logger.Exceptions).Exception);
    }

    [Fact]
    public void SetGroupEnabledState_RoutesGroupAndStateToQueryBackend()
    {
        var query = new FakeQueryBackend();
        var service = CreateService(new RecordingLogger(), new RecordingLifecycleBackend(), query);

        service.SetGroupEnabledState("Demo Group", false);

        Assert.Equal([("Demo Group", false)], query.GroupCalls);
    }

    [Fact]
    public void SetGroupEnabledState_PerRuleFailureIsLoggedAndOtherRulesAreNotAborted()
    {
        var logger = new RecordingLogger();
        var failure = new COMException("rule locked", unchecked((int)0x80070005));
        var query = new FakeQueryBackend
        {
            GroupResult = FirewallRuleQueryResult<int>.Success(
                2, [new FirewallRuleOperationFailure("Rule 3", failure)])
        };
        var service = CreateService(logger, new RecordingLifecycleBackend(), query);

        service.SetGroupEnabledState("Demo Group", true);

        var logged = Assert.Single(logger.Exceptions);
        Assert.Same(failure, logged.Exception);
        Assert.Contains("Rule 3", logged.Context);
    }

    [Fact]
    public void SetGroupEnabledState_BackendFailure_DoesNotThrowAndLogsException()
    {
        var logger = new RecordingLogger();
        var exception = new COMException("mpssvc stopped", unchecked((int)0x800706D9));
        var query = new FakeQueryBackend
        {
            GroupResult = FirewallRuleQueryResult<int>.Failure("group failed", exception)
        };
        var service = CreateService(logger, new RecordingLifecycleBackend(), query);

        service.SetGroupEnabledState("Demo Group", true);

        Assert.Same(exception, Assert.Single(logger.Exceptions).Exception);
    }

    [Fact]
    public async Task CleanUpOrphanedRulesAsync_DeletesOnlyRulesWhosePathIsMissing()
    {
        string existingPath = Assembly.GetExecutingAssembly().Location;
        var orphan = Rule("Orphan", @"C:\__mfw_missing__\gone.exe");
        FirewallRuleSnapshot[] kept =
        [
            // Windows allows this; deleting "Orphan" by name could remove it instead.
            Rule("Orphan", existingPath),
            Rule("Existing", existingPath),
            orphan with { Grouping = "Another product" },
            Rule("AnyApp", "*"),
            Rule("Uwp", "@{package}")
        ];
        var backend = new Fakes.InMemoryFirewallBackend();
        backend.Seed([orphan, .. kept]);
        var service = CreateService(new RecordingLogger(), backend, backend);

        var orphaned = await service.CleanUpOrphanedRulesAsync(CancellationToken.None);

        Assert.Equal(["Orphan"], orphaned);
        Assert.Equal(kept, backend.Rules);
    }

    [Fact]
    public async Task CleanUpOrphanedRulesAsync_RuleStillThereAfterDeletion_IsNotReportedAsDeleted()
    {
        // The recording backend reports success without removing anything.
        var lifecycle = new RecordingLifecycleBackend();
        var query = new FakeQueryBackend { Rules = [Rule("Orphan", @"C:\__mfw_missing__\gone.exe")] };
        var service = CreateService(new RecordingLogger(), lifecycle, query);

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => service.CleanUpOrphanedRulesAsync(CancellationToken.None));

        Assert.Equal(query.Rules, lifecycle.Deleted);
    }

    [Fact]
    public async Task CleanUpOrphanedRulesAsync_DeleteFailure_IsNotReportedAsDeleted()
    {
        var exception = new COMException("delete failed", unchecked((int)0x80070005));
        var lifecycle = new RecordingLifecycleBackend
        {
            Result = FirewallRuleLifecycleOperationResult.Failure("delete failed", exception)
        };
        var query = new FakeQueryBackend { Rules = [Rule("Orphan", @"C:\__mfw_missing__\gone.exe")] };
        var service = CreateService(new RecordingLogger(), lifecycle, query);

        var error = await Assert.ThrowsAsync<InvalidOperationException>(
            () => service.CleanUpOrphanedRulesAsync(CancellationToken.None));

        Assert.Same(exception, error.InnerException);
    }

    [Fact]
    public async Task CleanUpOrphanedRulesAsync_QueryFailure_ReturnsEmptyAndDeletesNothing()
    {
        var logger = new RecordingLogger();
        var lifecycle = new RecordingLifecycleBackend();
        var exception = new COMException("query failed", unchecked((int)0x80070005));
        var query = new FakeQueryBackend
        {
            QueryResult = FirewallRuleQueryResult<IReadOnlyList<FirewallRuleSnapshot>>.Failure("query failed", exception)
        };
        var service = CreateService(logger, lifecycle, query);

        var orphaned = await service.CleanUpOrphanedRulesAsync(CancellationToken.None);

        Assert.Empty(orphaned);
        Assert.Empty(lifecycle.Deleted);
        Assert.Same(exception, Assert.Single(logger.Exceptions).Exception);
    }

    [Fact]
    public void AllowingAProgram_DeletesOnlyItsGeneralBlockRules()
    {
        var lifecycle = new RecordingLifecycleBackend();
        var query = new FakeQueryBackend
        {
            Rules =
            [
                Rule("GeneralBlock", StoreAppPath, isAllow: false),
                Rule("GeneralBlock", @"C:\Apps\other.exe", isAllow: false),
                Rule("AllowRule", StoreAppPath),
                Rule("TcpBlock", StoreAppPath, protocol: 6, isAllow: false),
                Rule("PortBlock", StoreAppPath, isAllow: false, local: "443"),
                Rule("RemotePortBlock", StoreAppPath, isAllow: false, remote: "80"),
                Rule("ForeignBlock", StoreAppPath, isAllow: false) with { Grouping = "Another product" }
            ]
        };
        var service = CreateService(new RecordingLogger(), lifecycle, query);

        AllowProgram(service);

        Assert.Equal(1, query.QueryCalls);
        Assert.Equal([query.Rules[0]], lifecycle.Deleted);
    }

    [Fact]
    public void AllowingAProgram_QueryFailure_DeletesNothing()
    {
        var lifecycle = new RecordingLifecycleBackend();
        var query = new FakeQueryBackend
        {
            QueryResult = FirewallRuleQueryResult<IReadOnlyList<FirewallRuleSnapshot>>.Failure("query failed")
        };
        var service = CreateService(new RecordingLogger(), lifecycle, query);

        Assert.Throws<InvalidOperationException>(() => AllowProgram(service));

        Assert.Equal(1, query.QueryCalls);
        Assert.Empty(lifecycle.Deleted);
    }

    [Fact]
    public void AllowingAProgram_DeleteFailure_IsLoggedAndReportedToTheCaller()
    {
        var logger = new RecordingLogger();
        var exception = new COMException("delete failed", unchecked((int)0x80070005));
        var lifecycle = new RecordingLifecycleBackend
        {
            Result = FirewallRuleLifecycleOperationResult.Failure("delete failed", exception)
        };
        var query = new FakeQueryBackend { Rules = [Rule("GeneralBlock", StoreAppPath, isAllow: false)] };
        var service = CreateService(logger, lifecycle, query);

        // Block wins over Allow, so carrying on would create an Allow rule without effect.
        var error = Assert.Throws<InvalidOperationException>(() => AllowProgram(service));

        Assert.Same(exception, error.InnerException);
        Assert.Equal(query.Rules, lifecycle.Deleted);
        Assert.Same(exception, Assert.Single(logger.Exceptions).Exception);
    }

    private static FirewallRuleSnapshot Rule(
        string name,
        string applicationName,
        int protocol = 256,
        bool isAllow = true,
        string local = "*",
        string remote = "*")
        => new(name, "", true, (int)Directions.Outgoing, isAllow, protocol, applicationName, "", local, remote,
            "*", "*", int.MaxValue, "Minimal Firewall - MFW", "All", "");

    private static void AllowProgram(FirewallActionsService service)
        => service.CreateAdvancedRule(new AdvancedRuleViewModel
        {
            Name = "New allow",
            Status = "Allow",
            ApplicationName = StoreAppPath,
            Direction = Directions.Outgoing,
            Protocol = 256
        }, "All", "");

    private static FirewallActionsService CreateService(
        UserActivityLogger logger,
        IFirewallRuleLifecycleBackend lifecycle,
        IFirewallRuleQueryBackend query)
        => new(
                        logger,
            null!,
            null!,
            null!,
            null!,
            null!,
            null,
            null,
            lifecycle,
            query,
            new Fakes.InMemoryFirewallBackend());

    private sealed class RecordingLogger : UserActivityLogger
    {
        public List<(string Context, Exception Exception)> Exceptions { get; } = [];
        public List<string> DebugMessages { get; } = [];

        public override void LogException(string context, Exception ex) => Exceptions.Add((context, ex));

        public override void LogDebug(string message) => DebugMessages.Add(message);
    }

    private sealed class FakeQueryBackend : IFirewallRuleQueryBackend
    {
        public List<FirewallRuleSnapshot> Rules { get; init; } = [];
        public FirewallRuleQueryResult<IReadOnlyList<FirewallRuleSnapshot>>? QueryResult { get; init; }
        public FirewallRuleQueryResult<int> EnableResult { get; init; } = FirewallRuleQueryResult<int>.Success(0);
        public FirewallRuleQueryResult<int> GroupResult { get; init; } = FirewallRuleQueryResult<int>.Success(0);
        public int QueryCalls { get; private set; }
        public int EnableCalls { get; private set; }
        public List<(string Group, bool Enabled)> GroupCalls { get; } = [];

        public FirewallRuleQueryResult<IReadOnlyList<FirewallRuleSnapshot>> GetAllRuleSnapshots()
        {
            QueryCalls++;
            return QueryResult
                ?? FirewallRuleQueryResult<IReadOnlyList<FirewallRuleSnapshot>>.Success(Rules);
        }

        public FirewallRuleQueryResult<int> EnableMfwRules()
        {
            EnableCalls++;
            return EnableResult;
        }

        public FirewallRuleQueryResult<int> SetGroupEnabled(string groupName, bool isEnabled)
        {
            GroupCalls.Add((groupName, isEnabled));
            return GroupResult;
        }
    }

    private sealed class RecordingLifecycleBackend : IFirewallRuleLifecycleBackend
    {
        public List<FirewallRuleSnapshot> Deleted { get; } = [];
        public FirewallRuleLifecycleOperationResult Result { get; init; } = FirewallRuleLifecycleOperationResult.Success();

        public FirewallRuleLifecycleOperationResult DeleteExactRules(IReadOnlyList<FirewallRuleSnapshot> rules)
        {
            Deleted.AddRange(rules);
            return Result;
        }

        public FirewallRuleLifecycleOperationResult DeleteByName(IReadOnlyList<string> ruleNames)
            => throw new InvalidOperationException("Rule names are not unique.");

        public FirewallRuleLifecycleOperationResult DeleteByPath(IReadOnlyList<string> appPaths) => Result;
        public FirewallRuleLifecycleOperationResult DeleteUwp(IReadOnlyList<string> packageFamilyNames) => Result;
        public FirewallRuleLifecycleOperationResult DeleteByDescription(string description) => Result;
        public FirewallRuleLifecycleOperationResult DeleteByGroup(string groupName) => Result;
        public FirewallRuleLifecycleOperationResult DeleteAllMfwRules() => Result;
        public FirewallRuleLifecycleOperationResult EnableByName(string ruleName) => Result;
        public FirewallRuleLifecycleOperationResult DisableByName(string ruleName) => Result;
        public FirewallRuleLifecycleOperationResult DeleteConflictingServiceRules(string serviceName, Actions newAction, Directions newDirection) => Result;
    }
}
