using System;
using System.IO;
using System.Text.Json;
using System.Threading.Tasks;
using MinimalFirewall.TypedObjects;
using Xunit;

namespace MinimalFirewall.Tests;

public sealed class FirewallConfigTransferCoordinatorTests : IDisposable
{
    private readonly string _directory = Path.Combine(
        Path.GetTempPath(),
        $"mfw-transfer-tests-{Guid.NewGuid():N}");

    public FirewallConfigTransferCoordinatorTests()
        => Directory.CreateDirectory(_directory);

    [Theory]
    [InlineData("Block (inbound)", Actions.Block, Directions.Incoming)]
    [InlineData("Allow (aLl)", Actions.Allow, Directions.Incoming | Directions.Outgoing)]
    [InlineData("ALLOW Incoming", Actions.Allow, Directions.Incoming)]
    [InlineData("Block (outgoing)", Actions.Block, Directions.Outgoing)]
    [InlineData("block", Actions.Block, Directions.Outgoing)]
    public void WildcardImport_RecognizesExactLegacyAndCurrentActions(string label, Actions action, Directions direction)
    {
        Assert.True(WildcardAction.TryParse(label, out var parsedAction, out var parsedDirection));
        Assert.Equal(action, parsedAction);
        Assert.Equal(direction, parsedDirection);
        Assert.True(FirewallConfigTransferCoordinator.TryDeserializeAndValidate(WildcardJson(label), out _, out _));
    }

    [Theory]
    [InlineData("Block (unknown)")]
    [InlineData("AllowAll")]
    [InlineData("Block (inbound")]
    [InlineData("Allow (All) trailing")]
    [InlineData("Block Inbound Outbound")]
    public void WildcardImport_RejectsMalformedAction(string label)
    {
        Assert.False(FirewallConfigTransferCoordinator.TryDeserializeAndValidate(
            WildcardJson(label), out var result, out string error));
        Assert.Null(result);
        Assert.Contains("Wildcard rule #1", error);
    }

    private static string WildcardJson(string label) => JsonSerializer.Serialize(
        new ExportContainer { AdvancedRules = [], WildcardRules = [new WildcardRule { FolderPath = @"C:\Apps", ExeName = "*.exe", Action = label }] },
        ExportContainerJsonContext.Default.ExportContainer);

    [Fact]
    public void TryDeserializeAndValidate_MalformedOrEmptyJson_ReturnsCleanFailure()
    {
        Assert.False(FirewallConfigTransferCoordinator.TryDeserializeAndValidate(
            string.Empty,
            out ExportContainer? empty,
            out string emptyError));
        Assert.Null(empty);
        Assert.Contains("empty", emptyError, StringComparison.OrdinalIgnoreCase);

        Assert.False(FirewallConfigTransferCoordinator.TryDeserializeAndValidate(
            "{",
            out ExportContainer? malformed,
            out string malformedError));
        Assert.Null(malformed);
        Assert.Contains("valid", malformedError, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void TryDeserializeAndValidate_RejectsOversizedJsonBeforeParsing()
    {
        string oversized = new string(' ', 33);

        bool valid = FirewallConfigTransferCoordinator.TryDeserializeAndValidate(
            oversized,
            out ExportContainer? result,
            out string failureReason,
            maximumJsonBytes: 32);

        Assert.False(valid);
        Assert.Null(result);
        Assert.Contains("32-byte", failureReason, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("MFW - Temp Allow - Test", "")]
    [InlineData("Temp Allow - Test", "")]
    [InlineData("renamed", "Minimal Firewall temporary allowance: 123")]
    public void ImportRefusesReservedTemporaryGrantMetadata(string name, string description)
    {
        var vm = new AdvancedRuleViewModel { Name = name, Description = description,
            Status = "Allow", Direction = Directions.Outgoing, Protocol = 256 };
        var json = JsonSerializer.Serialize(new ExportContainer { AdvancedRules = [vm] },
            ExportContainerJsonContext.Default.ExportContainer);
        Assert.False(FirewallConfigTransferCoordinator.TryDeserializeAndValidate(json, out var container, out var reason));
        Assert.Null(container);
        Assert.Contains("Temporary allowances", reason);
    }

    [Theory]
    [InlineData(RuleType.UWP, "", "")]
    [InlineData(RuleType.Advanced, "S-1-15-2-123", "")]
    [InlineData(RuleType.Program, "", "UWP App; PFN=Example")]
    public void PackageRuleIsSkippedOnImportAndNeverCreatedWithoutItsScope(RuleType type, string sid, string description)
    {
        var rule = new AdvancedRuleViewModel { Name = "test", Direction = Directions.Outgoing,
            Status = "Allow", Protocol = 256, Type = type, LocalAppPackageId = sid, Description = description };
        var ordinary = new AdvancedRuleViewModel { Name = "ordinary", Direction = Directions.Outgoing, Status = "Block", Protocol = 6 };
        var json = JsonSerializer.Serialize(new ExportContainer { AdvancedRules = [rule, ordinary] },
            ExportContainerJsonContext.Default.ExportContainer);
        Assert.True(FirewallConfigTransferCoordinator.TryDeserializeAndValidate(json, out var result, out _));
        Assert.Equal("ordinary", Assert.Single(result!.AdvancedRules).Name);
        Assert.Equal(1, result.SkippedPackageRules);
        Assert.Throws<NotSupportedException>(() => FirewallRuleCreationMapper.FromViewModel(rule, null, null));
    }

    [Fact]
    public void TryDeserializeAndValidate_InvalidRuleFields_RejectsWholePayload()
    {
        var invalid = new ExportContainer
        {
            AdvancedRules =
            [
                new AdvancedRuleViewModel
                {
                    Name = string.Empty,
                    Status = "Allow",
                    Direction = Directions.Outgoing,
                    Protocol = 6
                }
            ]
        };
        string json = JsonSerializer.Serialize(
            invalid,
            ExportContainerJsonContext.Default.ExportContainer);

        Assert.False(FirewallConfigTransferCoordinator.TryDeserializeAndValidate(
            json,
            out ExportContainer? result,
            out string failureReason));
        Assert.Null(result);
        Assert.Contains("Advanced rule #1", failureReason);
    }

    [Fact]
    public void TryDeserializeAndValidate_ValidLegacyShapeAndUnknownProperties_RemainsCompatible()
    {
        const string json = """
        {
          "ExportDate": "2026-11-24T12:00:00Z",
          "AdvancedRules": [],
          "WildcardRules": null,
          "FutureProperty": "ignored"
        }
        """;

        bool valid = FirewallConfigTransferCoordinator.TryDeserializeAndValidate(
            json,
            out ExportContainer? result,
            out string failureReason);

        Assert.True(valid, failureReason);
        Assert.NotNull(result);
        Assert.Empty(result!.AdvancedRules);
        Assert.Empty(result.WildcardRules);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("{\"UnrelatedRules\":[]}")]
    [InlineData("{\"AdvancedRules\":null,\"WildcardRules\":null}")]
    public void TryDeserializeAndValidate_DoesNotTreatUnrecognizedJsonAsEmptyBackup(string json)
    {
        Assert.False(FirewallConfigTransferCoordinator.TryDeserializeAndValidate(json, out _, out _));
    }

    [Fact]
    public void TryDeserializeAndValidate_CanonicalizesAcceptedActionCasing()
    {
        const string json = """{"AdvancedRules":[{"Name":"Test","Status":"allow","Direction":2,"Protocol":6}]}""";
        Assert.True(FirewallConfigTransferCoordinator.TryDeserializeAndValidate(json, out var backup, out var error), error);
        Assert.Equal("Allow", Assert.Single(backup!.AdvancedRules).Status);
    }

    [Fact]
    public async Task ReadImportPreviewAsync_RejectsFilesAboveConfiguredLimit()
    {
        string path = Path.Combine(_directory, "oversized.json");
        await File.WriteAllTextAsync(path, new string('x', 33), TestContext.Current.CancellationToken);
        var coordinator = new FirewallConfigTransferCoordinator(maximumImportFileBytes: 32);

        await Assert.ThrowsAsync<InvalidDataException>(
            () => coordinator.ReadImportPreviewAsync(path, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task ReadImportPreviewAsync_ReturnsCountsAndCanonicalFullPath()
    {
        string path = Path.Combine(_directory, ".", "backup.json");
        var container = new ExportContainer
        {
            ExportDate = DateTime.UtcNow,
            AdvancedRules =
            [
                new AdvancedRuleViewModel
                {
                    Name = "Allow Client",
                    Status = "Allow",
                    Direction = Directions.Outgoing,
                    Protocol = 6
                }
            ],
            WildcardRules =
            [
                new WildcardRule
                {
                    FolderPath = @"%ProgramFiles%\Client\*",
                    ExeName = "*.exe",
                    Action = "Block Outbound"
                }
            ]
        };
        await File.WriteAllTextAsync(
            path,
            JsonSerializer.Serialize(container, ExportContainerJsonContext.Default.ExportContainer),
            TestContext.Current.CancellationToken);

        var preview = await new FirewallConfigTransferCoordinator().ReadImportPreviewAsync(path, TestContext.Current.CancellationToken);

        Assert.Equal(Path.GetFullPath(path), preview.FullPath);
        Assert.Equal(1, preview.AdvancedRuleCount);
        Assert.Equal(1, preview.AllowRuleCount);
        Assert.Equal(1, preview.WildcardRuleCount);
    }

    [Fact]
    public async Task ExportAsync_WhenSerializationFails_PreservesExistingDestination()
    {
        string path = Path.Combine(_directory, "existing.json");
        await File.WriteAllTextAsync(path, "previous-good-backup", TestContext.Current.CancellationToken);
        var coordinator = new FirewallConfigTransferCoordinator();

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => coordinator.ExportAsync(
                path,
                () => throw new InvalidOperationException("serializer failed"),
                TestContext.Current.CancellationToken));

        Assert.Equal("previous-good-backup", await File.ReadAllTextAsync(path, TestContext.Current.CancellationToken));
        Assert.Empty(Directory.GetFiles(_directory, "*.tmp"));
    }

    [Fact]
    public async Task ExportAsync_ReplacesDestinationOnlyAfterCompleteTemporaryWrite()
    {
        string path = Path.Combine(_directory, "backup.json");
        await File.WriteAllTextAsync(path, "old", TestContext.Current.CancellationToken);
        var coordinator = new FirewallConfigTransferCoordinator();

        await coordinator.ExportAsync(path, () => Task.FromResult("{\"ExportDate\":\"2026-11-25T00:00:00Z\"}"), TestContext.Current.CancellationToken);

        Assert.Contains("ExportDate", await File.ReadAllTextAsync(path, TestContext.Current.CancellationToken));
        Assert.Empty(Directory.GetFiles(_directory, "*.tmp"));
    }

    private static bool Validate(AdvancedRuleViewModel rule, out string failureReason) =>
        FirewallConfigTransferCoordinator.TryDeserializeAndValidate(
            JsonSerializer.Serialize(
                new ExportContainer { AdvancedRules = [rule] },
                ExportContainerJsonContext.Default.ExportContainer),
            out _,
            out failureReason);

    private static AdvancedRuleViewModel Rule(int protocol, string localPorts = "*", string remotePorts = "*",
        string remoteAddresses = "*", string icmp = "") => new()
    {
        Name = "Rule",
        Status = "Allow",
        Direction = Directions.Outgoing,
        ApplicationName = @"C:\Program Files\App\app.exe",
        Protocol = protocol,
        LocalPorts = localPorts,
        RemotePorts = remotePorts,
        LocalAddresses = "*",
        RemoteAddresses = remoteAddresses,
        IcmpTypesAndCodes = icmp,
    };

    [Theory]
    [InlineData(6, "*", "80-x", "*", "")]
    [InlineData(6, "70000", "*", "*", "")]
    [InlineData(6, "*", "443", "not-an-ip", "")]
    [InlineData(256, "*", "443", "*", "")]
    [InlineData(1, "*", "443", "*", "")]
    [InlineData(6, "*", "*", "*", "8:0")]
    [InlineData(1, "*", "*", "*", "300")]
    public void TryDeserializeAndValidate_RejectsPortsAddressesAndIcmpThatWindowsWouldRefuse(
        int protocol, string localPorts, string remotePorts, string remoteAddresses, string icmp)
    {
        // Replace deletes the current rules first; such a rule used to fail only after that.
        Assert.False(Validate(Rule(protocol, localPorts, remotePorts, remoteAddresses, icmp), out string failureReason));
        Assert.Contains("Advanced rule #1", failureReason);
    }

    [Theory]
    [InlineData(6, "RPC", "*", "LocalSubnet,10.0.0.0/255.0.0.0", "")]
    [InlineData(17, "*", "53,5353-5355", "192.168.1.0/24,fe80::/64", "")]
    [InlineData(1, "*", "*", "Internet", "8:*,0")]
    [InlineData(256, "*", "*", "1.1.1.1-1.1.1.9", "")]
    public void TryDeserializeAndValidate_AcceptsRulesAsWindowsReportsThem(
        int protocol, string localPorts, string remotePorts, string remoteAddresses, string icmp)
    {
        Assert.True(Validate(Rule(protocol, localPorts, remotePorts, remoteAddresses, icmp), out string failureReason), failureReason);
    }

    [Fact]
    public void TryDeserializeAndValidate_ChecksWildcardPortsAndAddresses()
    {
        string Json(string remotePorts, int protocol) => JsonSerializer.Serialize(
            new ExportContainer
            {
                WildcardRules = [new WildcardRule { FolderPath = @"C:\Apps", Action = "Allow (All)", Protocol = protocol, RemotePorts = remotePorts }]
            },
            ExportContainerJsonContext.Default.ExportContainer);

        Assert.False(FirewallConfigTransferCoordinator.TryDeserializeAndValidate(Json("abc", 6), out _, out _));
        Assert.False(FirewallConfigTransferCoordinator.TryDeserializeAndValidate(Json("443", 1), out _, out _));
        // Any protocol with ports becomes a TCP and a UDP rule when the wildcard is applied.
        Assert.True(FirewallConfigTransferCoordinator.TryDeserializeAndValidate(Json("443", 256), out _, out string reason), reason);
    }

    [Fact]
    public async Task ReadImportPreview_CountsAllowRulesWithoutAProgram()
    {
        var everyApp = Rule(6, remotePorts: "443");
        everyApp.ApplicationName = string.Empty;
        var service = Rule(6, remotePorts: "443");
        service.ApplicationName = string.Empty;
        service.ServiceName = "Dnscache";
        string path = Path.Combine(_directory, "backup.json");
        await File.WriteAllTextAsync(path, JsonSerializer.Serialize(
            new ExportContainer { AdvancedRules = [everyApp, service, Rule(6)] },
            ExportContainerJsonContext.Default.ExportContainer), TestContext.Current.CancellationToken);

        var preview = await new FirewallConfigTransferCoordinator().ReadImportPreviewAsync(path, TestContext.Current.CancellationToken);

        Assert.Equal(3, preview.AllowRuleCount);
        Assert.Equal(1, preview.AllProgramsAllowRuleCount);
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(_directory, recursive: true);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}
