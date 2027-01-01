using System.IO;
using System.Text;
using System.Text.Json;
using MinimalFirewall.TypedObjects;

namespace MinimalFirewall;

internal sealed record FirewallConfigImportPreview(
    string FullPath,
    string JsonContent,
    int AdvancedRuleCount,
    int AllowRuleCount,
    int WildcardRuleCount,
    int AllProgramsAllowRuleCount = 0,
    int SkippedPackageRuleCount = 0);

/// <summary>
/// Owns the file-system and validation boundary for user-selected firewall backups.
/// Parsing and complete validation happen before any firewall task is enqueued.
/// </summary>
internal sealed class FirewallConfigTransferCoordinator
{
    internal const long DefaultMaximumImportFileBytes = 10L * 1024 * 1024;
    internal const int MaximumRulesPerCategory = 5000;
    private static readonly Encoding StrictUtf8 = new UTF8Encoding(false, true);
    private readonly long _maximumImportFileBytes;

    internal FirewallConfigTransferCoordinator(
        long maximumImportFileBytes = DefaultMaximumImportFileBytes)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maximumImportFileBytes, 1);
        _maximumImportFileBytes = maximumImportFileBytes;
    }

    internal async Task<FirewallConfigImportPreview> ReadImportPreviewAsync(
        string filePath,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        string fullPath = Path.GetFullPath(filePath);

        await using var stream = new FileStream(
            fullPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize: 64 * 1024,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        if (stream.Length == 0)
        {
            throw new InvalidDataException("The selected firewall backup is empty.");
        }

        if (stream.Length > _maximumImportFileBytes)
        {
            throw new InvalidDataException(
                $"The selected firewall backup exceeds the {_maximumImportFileBytes:N0}-byte import limit.");
        }

        using var reader = new StreamReader(
            stream,
            StrictUtf8,
            detectEncodingFromByteOrderMarks: true,
            bufferSize: 64 * 1024,
            leaveOpen: true);

        string jsonContent = await reader.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
        if (StrictUtf8.GetByteCount(jsonContent) > _maximumImportFileBytes)
        {
            throw new InvalidDataException(
                $"The selected firewall backup exceeds the {_maximumImportFileBytes:N0}-byte import limit.");
        }

        if (!TryDeserializeAndValidate(
                jsonContent,
                out ExportContainer? container,
                out string failureReason,
                _maximumImportFileBytes))
        {
            throw new InvalidDataException(failureReason);
        }

        var advancedRules = container!.AdvancedRules;
        return new FirewallConfigImportPreview(
            fullPath,
            jsonContent,
            advancedRules.Count,
            advancedRules.Count(rule => string.Equals(
                rule.Status,
                "Allow",
                StringComparison.OrdinalIgnoreCase)),
            container.WildcardRules.Count,
            advancedRules.Count(IsAllProgramsAllowRule),
            container.SkippedPackageRules);
    }

    /// <summary>An Allow rule tied to no program, service or package opens its ports for every application.</summary>
    internal static bool IsAllProgramsAllowRule(AdvancedRuleViewModel rule) =>
        string.Equals(rule.Status, "Allow", StringComparison.OrdinalIgnoreCase) &&
        IsAny(rule.ApplicationName) &&
        IsAny(rule.ServiceName);

    private static bool IsAny(string? value) =>
        string.IsNullOrWhiteSpace(value) || value.Trim() == "*" ||
        value.Trim().Equals("Any", StringComparison.OrdinalIgnoreCase);

    // Address keywords Windows Firewall accepts in a rule.
    private static readonly HashSet<string> AddressKeywords = new(StringComparer.OrdinalIgnoreCase)
    {
        "LocalSubnet", "DNS", "DHCP", "WINS", "DefaultGateway", "Internet", "Intranet",
        "IntranetRemoteAccess", "PlayToDevice", "Ply2Renders", "CaptivePortal", "RemoteCorpNetwork",
    };

    private static IEnumerable<string> Tokens(string value) =>
        value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    /// <summary>Numbers, ranges ("80-88") and Windows port keywords ("RPC", "IPHTTPS"...).</summary>
    private static bool IsValidPortList(string? value) =>
        IsAny(value) || Tokens(value!).All(token => PortRange.TryParse(token, out _));

    /// <summary>Addresses, ranges, "a.b.c.d/24", "a.b.c.d/255.255.255.0" (as Windows reports them) and keywords.</summary>
    private static bool IsValidAddressList(string? value) =>
        IsAny(value) || Tokens(value!).All(IsValidAddressToken);

    private static bool IsValidAddressToken(string token)
    {
        if (AddressKeywords.Contains(token) || IPAddressRange.TryParse(token, out _))
        {
            return true;
        }

        string[] parts = token.Split('/');
        return parts.Length == 2 &&
               System.Net.IPAddress.TryParse(parts[0], out var address) &&
               System.Net.IPAddress.TryParse(parts[1], out var mask) &&
               address.AddressFamily == mask.AddressFamily;
    }

    /// <summary>"8", "8:0", "3:*" or "*".</summary>
    private static bool IsValidIcmpList(string value) =>
        Tokens(value).All(token =>
        {
            string[] parts = token.Split(':');
            return parts.Length is 1 or 2 && parts.All(part => part == "*" || byte.TryParse(part, out _));
        });

    private const int Tcp = 6;
    private const int Udp = 17;
    private const int IcmpV4 = 1;
    private const int IcmpV6 = 58;
    private const int AnyProtocol = 256;

    /// <summary>
    /// Checks the fields Windows would reject when the rule is created, so a bad backup is
    /// refused before any firewall rule is touched.
    /// </summary>
    private static bool TryValidateTraffic(
        int protocol,
        string? localPorts,
        string? remotePorts,
        string? localAddresses,
        string? remoteAddresses,
        string? icmpTypesAndCodes,
        bool portsAllowedWithAnyProtocol,
        out string problem)
    {
        problem = string.Empty;
        if (!IsValidPortList(localPorts) || !IsValidPortList(remotePorts))
        {
            problem = $"Invalid ports '{localPorts}' / '{remotePorts}'.";
            return false;
        }

        bool hasPorts = !IsAny(localPorts) || !IsAny(remotePorts);
        bool portProtocol = protocol is Tcp or Udp || (portsAllowedWithAnyProtocol && protocol == AnyProtocol);
        if (hasPorts && !portProtocol)
        {
            problem = "Ports can only be set for TCP or UDP.";
            return false;
        }

        if (!IsValidAddressList(localAddresses) || !IsValidAddressList(remoteAddresses))
        {
            problem = $"Invalid addresses '{localAddresses}' / '{remoteAddresses}'.";
            return false;
        }

        if (!IsAny(icmpTypesAndCodes))
        {
            if (protocol is not (IcmpV4 or IcmpV6))
            {
                problem = "ICMP types can only be set for ICMPv4 or ICMPv6.";
                return false;
            }

            if (!IsValidIcmpList(icmpTypesAndCodes!))
            {
                problem = $"Invalid ICMP types '{icmpTypesAndCodes}'.";
                return false;
            }
        }

        return true;
    }

    internal async Task ExportAsync(
        string filePath,
        Func<Task<string>> createJson,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        ArgumentNullException.ThrowIfNull(createJson);

        string fullPath = Path.GetFullPath(filePath);
        string? directory = Path.GetDirectoryName(fullPath);
        if (string.IsNullOrEmpty(directory))
        {
            throw new InvalidOperationException("The export destination must include a directory.");
        }

        Directory.CreateDirectory(directory);
        string temporaryPath = $"{fullPath}.{Guid.NewGuid():N}.tmp";

        try
        {
            string jsonContent = await createJson().ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(jsonContent))
            {
                throw new InvalidDataException("The firewall backup serializer returned no content.");
            }

            byte[] payload = StrictUtf8.GetBytes(jsonContent);
            await using (var stream = new FileStream(
                temporaryPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                bufferSize: 64 * 1024,
                FileOptions.Asynchronous | FileOptions.WriteThrough))
            {
                await stream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
            }

            // The temporary file is in the destination directory, so replacement stays
            // on the same volume and does not expose a partially-written backup.
            File.Move(temporaryPath, fullPath, overwrite: true);
        }
        finally
        {
            try
            {
                if (File.Exists(temporaryPath))
                {
                    File.Delete(temporaryPath);
                }
            }
            catch (IOException)
            {
                // Cleanup must not mask the export failure or damage the previous backup.
            }
            catch (UnauthorizedAccessException)
            {
                // Cleanup is best-effort; the unique temporary file is safe to retry manually.
            }
        }
    }

    internal static bool TryDeserializeAndValidate(
        string? jsonContent,
        out ExportContainer? container,
        out string failureReason,
        long maximumJsonBytes = DefaultMaximumImportFileBytes)
    {
        container = null;
        failureReason = string.Empty;

        if (jsonContent is null)
        {
            failureReason = "The firewall backup is empty.";
            return false;
        }

        if (Encoding.UTF8.GetByteCount(jsonContent) > maximumJsonBytes)
        {
            failureReason = $"The selected firewall backup exceeds the {maximumJsonBytes:N0}-byte import limit.";
            return false;
        }

        if (string.IsNullOrWhiteSpace(jsonContent))
        {
            failureReason = "The firewall backup is empty.";
            return false;
        }

        try
        {
            // Unknown fields are forward compatible, but an unrelated JSON object is
            // not an empty backup: Replace would delete the current rules.
            using var document = JsonDocument.Parse(jsonContent);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object ||
                !(HasArray(root, "AdvancedRules") || HasArray(root, "WildcardRules")))
            {
                failureReason = "The selected backup must contain an AdvancedRules or WildcardRules array.";
                return false;
            }

            container = root.Deserialize(ExportContainerJsonContext.Default.ExportContainer);
        }
        catch (JsonException)
        {
            failureReason = "The selected file is not a valid Minimal Firewall rules backup.";
            return false;
        }
        catch (NotSupportedException)
        {
            failureReason = "The selected firewall backup uses an unsupported data format.";
            return false;
        }

        if (container is null)
        {
            failureReason = "The selected file does not contain a firewall backup.";
            return false;
        }

        if (container.AdvancedRules.Count > MaximumRulesPerCategory ||
            container.WildcardRules.Count > MaximumRulesPerCategory)
        {
            failureReason = $"A firewall backup cannot contain more than {MaximumRulesPerCategory:N0} rules of each category.";
            container = null;
            return false;
        }

        for (int index = 0; index < container.AdvancedRules.Count; index++)
        {
            AdvancedRuleViewModel? rule = container.AdvancedRules[index];
            if (rule is null)
            {
                failureReason = $"Advanced rule #{index + 1} is empty.";
                container = null;
                return false;
            }

            if (TemporaryGrantGuard.IsReserved(rule))
            {
                failureReason = $"Advanced rule #{index + 1}: {TemporaryGrantGuard.Message}";
                container = null;
                return false;
            }
            // Left out below: creating it would drop the package limit and apply it to every
            // program. One such rule must not make the rest of the backup unusable.
            if (FirewallRuleCreationMapper.HasPackageScope(rule))
            {
                continue;
            }

            // Older exported backups may omit Status. The existing rule-creation path
            // treated any non-Allow value as Block; make that legacy behavior explicit and fail-closed.
            if (string.IsNullOrWhiteSpace(rule.Status))
            {
                rule.Status = "Block";
            }

            int direction = (int)rule.Direction;
            int allowedDirections = (int)(Directions.Incoming | Directions.Outgoing);
            if (string.IsNullOrWhiteSpace(rule.Name) ||
                !(string.Equals(rule.Status, "Allow", StringComparison.OrdinalIgnoreCase) ||
                  string.Equals(rule.Status, "Block", StringComparison.OrdinalIgnoreCase)) ||
                direction == 0 ||
                (direction & ~allowedDirections) != 0 ||
                rule.Protocol is < 0 or > 256)
            {
                failureReason = $"Advanced rule #{index + 1} has invalid required fields.";
                container = null;
                return false;
            }

            if (!TryValidateTraffic(rule.Protocol, rule.LocalPorts, rule.RemotePorts, rule.LocalAddresses,
                    rule.RemoteAddresses, rule.IcmpTypesAndCodes, portsAllowedWithAnyProtocol: false, out string problem))
            {
                failureReason = $"Advanced rule #{index + 1} ('{rule.Name}'): {problem}";
                container = null;
                return false;
            }

            // Rule creation expects the canonical form; preview must agree with what is applied.
            rule.Status = string.Equals(rule.Status, "Allow", StringComparison.OrdinalIgnoreCase) ? "Allow" : "Block";
        }

        container.SkippedPackageRules = container.AdvancedRules.RemoveAll(FirewallRuleCreationMapper.HasPackageScope);

        for (int index = 0; index < container.WildcardRules.Count; index++)
        {
            WildcardRule? rule = container.WildcardRules[index];
            if (rule is null)
            {
                failureReason = $"Wildcard rule #{index + 1} is empty.";
                container = null;
                return false;
            }

            if (string.IsNullOrWhiteSpace(rule.FolderPath) ||
                !WildcardAction.TryParse(rule.Action, out _, out _) ||
                rule.Protocol is < 0 or > 256)
            {
                failureReason = $"Wildcard rule #{index + 1} has invalid required fields.";
                container = null;
                return false;
            }

            // A wildcard with ports and "Any" protocol becomes a TCP and a UDP rule when applied.
            if (!TryValidateTraffic(rule.Protocol, rule.LocalPorts, rule.RemotePorts, null,
                    rule.RemoteAddresses, null, portsAllowedWithAnyProtocol: true, out string problem))
            {
                failureReason = $"Wildcard rule #{index + 1} ('{rule.FolderPath}'): {problem}";
                container = null;
                return false;
            }
        }

        return true;
    }

    private static bool HasArray(JsonElement root, string name)
        => root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Array;
}
