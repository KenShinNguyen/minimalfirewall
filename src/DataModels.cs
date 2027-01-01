using System.IO;
using System.ComponentModel;
using System.Text.Json.Serialization;
using MinimalFirewall.TypedObjects;

namespace MinimalFirewall;

public class ExportContainer
{
    public DateTime ExportDate { get; set; }

    private List<AdvancedRuleViewModel> _advancedRules = [];
    public List<AdvancedRuleViewModel> AdvancedRules
    {
        get => _advancedRules;
        set => _advancedRules = value ?? [];
    }

    private List<WildcardRule> _wildcardRules = [];
    public List<WildcardRule> WildcardRules
    {
        get => _wildcardRules;
        set => _wildcardRules = value ?? [];
    }

    /// <summary>Microsoft Store rules left out while reading a backup; they cannot be recreated safely.</summary>
    [JsonIgnore]
    public int SkippedPackageRules { get; set; }
}

public enum SearchMode { Name, Path }
public enum RuleType { Program, Service, UWP, Wildcard, Advanced }
public enum ChangeType { New, Modified, Deleted }

public class FirewallRuleChange
{
    public ChangeType Type { get; set; }

    // Ensure Rule is never null to prevent crashes in computed properties below
    private AdvancedRuleViewModel _rule = new();
    public AdvancedRuleViewModel Rule
    {
        get => _rule;
        set => _rule = value ?? new();
    }

    public AdvancedRuleViewModel? OldRule { get; set; }
    public DateTime Timestamp { get; set; } = DateTime.Now;

    // Computed properties for easy UI binding or logging
    public string Name => Rule.Name;
    public string Status => Rule.Status;
    public string ProtocolName => Rule.ProtocolName;
    public string LocalPorts => Rule.LocalPorts;
    public string RemotePorts => Rule.RemotePorts;
    public string LocalAddresses => Rule.LocalAddresses;
    public string RemoteAddresses => Rule.RemoteAddresses;
    public string ApplicationName => Rule.ApplicationName;
    public string ServiceName => Rule.ServiceName;
    public string Profiles => Rule.Profiles;
    public string Grouping => Rule.Grouping;
    public string Description => Rule.Description;
    public string Publisher { get; set; } = string.Empty;
    public string Intervention { get; set; } = string.Empty;
}

public class UnifiedRuleViewModel
{
    public string Name { get; set; } = string.Empty;
    public string Path { get; set; } = string.Empty;
    public string Status { get; set; } = string.Empty;
    public RuleType Type { get; set; }

    [JsonIgnore]
    public string RuleTarget => Type switch
    {
        RuleType.Program => Path,
        RuleType.Service => Name,
        RuleType.UWP => UwpPackageFamilyName ?? string.Empty,
        _ => string.Empty
    };

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? UwpPackageFamilyName { get; set; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public WildcardRule? WildcardDefinition { get; set; }
}

public class AggregatedRuleViewModel : AdvancedRuleViewModel
{
    public string InboundStatus { get; set; } = string.Empty;
    public string OutboundStatus { get; set; } = string.Empty;
    public List<AdvancedRuleViewModel> UnderlyingRules { get; set; } = [];
}

public class AdvancedRuleViewModel
{
    public string Name { get; set; } = string.Empty;
    public string Status { get; set; } = string.Empty;
    public bool IsEnabled { get; set; }
    public Directions Direction { get; set; }
    public string LocalPorts { get; set; } = string.Empty;
    public string RemotePorts { get; set; } = string.Empty;
    public int Protocol { get; set; }
    public string ProtocolName { get; set; } = string.Empty;
    public string ApplicationName { get; set; } = string.Empty;
    public string ServiceName { get; set; } = string.Empty;
    public string LocalAddresses { get; set; } = string.Empty;
    public string RemoteAddresses { get; set; } = string.Empty;
    public string Profiles { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public string Grouping { get; set; } = string.Empty;
    public RuleType Type { get; set; }
    public WildcardRule? WildcardDefinition { get; set; }
    public string InterfaceTypes { get; set; } = string.Empty;
    public string IcmpTypesAndCodes { get; set; } = string.Empty;
    public DateTime? DateAdded { get; set; }
    public string AutoAllowedPublisher { get; set; } = string.Empty;

    /// <summary>App package (AppContainer) SID the rule is limited to; preserved in backup so it cannot be mistaken for an unscoped rule.</summary>
    public string LocalAppPackageId { get; set; } = string.Empty;

    /// <summary>Windows accounts (SDDL) the rule is limited to; empty for every account. Preserved in backups so the rule is not restored wider.</summary>
    public string LocalUser { get; set; } = string.Empty;

    // Checks if all firewall-relevant properties match (Case-Insensitive for strings)
    public bool HasSameSettings(AdvancedRuleViewModel? other)
    {
        if (other is null)
        {
            return false;
        }

        static bool Eq(string? a, string? b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

        return Eq(Name, other.Name) &&
               Eq(Description, other.Description) &&
               IsEnabled == other.IsEnabled &&
               Eq(Status, other.Status) &&
               Direction == other.Direction &&
               Protocol == other.Protocol &&
               Eq(LocalAppPackageId, other.LocalAppPackageId) &&
               Eq(LocalUser, other.LocalUser) &&
               Eq(ApplicationName, other.ApplicationName) &&
               Eq(ServiceName, other.ServiceName) &&
               Eq(LocalPorts, other.LocalPorts) &&
               Eq(RemotePorts, other.RemotePorts) &&
               Eq(LocalAddresses, other.LocalAddresses) &&
               Eq(RemoteAddresses, other.RemoteAddresses) &&
               Eq(Profiles, other.Profiles) &&
               Eq(Grouping, other.Grouping) &&
               Eq(InterfaceTypes, other.InterfaceTypes) &&
               Eq(IcmpTypesAndCodes, other.IcmpTypesAndCodes);
    }
}

public class FirewallRuleHashModel
{
    public string? Name { get; set; }
    public string? Description { get; set; }
    public string? ApplicationName { get; set; }
    public string? ServiceName { get; set; }
    public int Protocol { get; set; }
    public string? LocalPorts { get; set; }
    public string? RemotePorts { get; set; }
    public string? LocalAddresses { get; set; }
    public string? RemoteAddresses { get; set; }
    public int Direction { get; set; }
    public int Action { get; set; }
    public bool Enabled { get; set; }
}

public class ProgramViewModel
{
    public string Name { get; set; } = string.Empty;
    public string ExePath { get; set; } = string.Empty;
}

public class RuleFilterViewModel : INotifyPropertyChanged
{
    private bool _isEnabled = true;
    public string Name { get; set; } = string.Empty;
    public RuleType Type { get; set; }
    public bool IsEnabled
    {
        get => _isEnabled;
        set
        {
            _isEnabled = value;
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsEnabled)));
        }
    }
    public event PropertyChangedEventHandler? PropertyChanged;
}

public class PendingConnectionViewModel
{
    public string ProcessId { get; set; } = string.Empty;
    public string CommandLine { get; set; } = string.Empty;
    public string ParentProcessId { get; set; } = string.Empty;
    public string ParentProcessName { get; set; } = string.Empty;
    public string ProcessOwner { get; set; } = string.Empty;
    public string AppPath { get; set; } = string.Empty;
    public string FileName => Path.GetFileName(AppPath);
    public string Direction { get; set; } = string.Empty;
    public string ServiceName { get; set; } = string.Empty;

    /// <summary>
    /// True once the user chose which services of a shared svchost.exe a decision is for.
    /// Without it, rules are never created for a host that runs several services.
    /// </summary>
    public bool ServicesConfirmed { get; set; }

    /// <summary>
    /// Windows blocked this connection although a rule allows one of its services: the service acts
    /// for a user account, and Windows then ignores rules for the service name.
    /// </summary>
    public bool ServiceRuleIgnored { get; set; }

    /// <summary>The user chose to decide for the services that act for the signed-in Windows account.</summary>
    public bool AccountChosen { get; set; }

    public string Protocol { get; set; } = string.Empty;

    // Friendly name for the IANA protocol number reported by Event 5157.
    // Falls back to the raw value if unrecognized.
    public string ProtocolDisplay => Protocol switch
    {
        "1" => "ICMPv4",
        "2" => "IGMP",
        "6" => "TCP",
        "17" => "UDP",
        "58" => "ICMPv6",
        _ => Protocol
    };

    public string RemotePort { get; set; } = string.Empty;
    public string RemoteAddress { get; set; } = string.Empty;
    public string LocalPort { get; set; } = string.Empty;
    public string LocalAddress { get; set; } = string.Empty;
    public string FilterId { get; set; } = string.Empty;
    public string LayerId { get; set; } = string.Empty;

    /// <summary>When the blocked attempt was observed (local time).</summary>
    public DateTime ObservedAt { get; set; } = DateTime.Now;
}

public class WildcardRule
{
    public string FolderPath { get; set; } = string.Empty;
    public string ExeName { get; set; } = string.Empty;
    public string Action { get; set; } = string.Empty;
    public int Protocol { get; set; } = 256; // 256 is the magic number for "Any" protocol
    public string LocalPorts { get; set; } = "*";
    public string RemotePorts { get; set; } = "*";
    public string RemoteAddresses { get; set; } = "*";
}

[JsonSerializable(typeof(List<WildcardRule>))]
internal partial class WildcardRuleJsonContext : JsonSerializerContext { }

[JsonSerializable(typeof(ExportContainer))]
internal partial class ExportContainerJsonContext : JsonSerializerContext { }

public class UwpApp
{
    public string Name { get; set; } = string.Empty;
    public string PackageFamilyName { get; set; } = string.Empty;
    public string Publisher { get; set; } = string.Empty;
    public string Status { get; set; } = "Undefined";
}

[JsonSerializable(typeof(List<UwpApp>))]
internal partial class UwpAppJsonContext : JsonSerializerContext { }

public class ServiceViewModel
{
    public string ServiceName { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string ExePath { get; set; } = string.Empty;
}

public class RuleCacheModel
{
    public string? ProgramRules { get; set; }
    public string? AdvancedRules { get; set; }
}

[JsonSourceGenerationOptions(DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(List<UnifiedRuleViewModel>))]
[JsonSerializable(typeof(List<AdvancedRuleViewModel>))]
[JsonSerializable(typeof(RuleCacheModel))]
internal partial class CacheJsonContext : JsonSerializerContext { }

public enum FirewallTaskType
{
    ApplyApplicationRule,
    ApplyServiceRule,
    ApplyUwpRule,
    DeleteApplicationRules,
    DeleteUwpRules,
    DeleteAdvancedRules,
    DeleteGroup,
    DeleteWildcardRules,
    ProcessPendingConnection,
    AcceptForeignRule,
    EnableForeignRule,
    DeleteForeignRule,
    DisableForeignRule,
    AcceptAllForeignRules,
    CreateAdvancedRule,
    AddWildcardRule,
    SetGroupEnabledState,
    UpdateWildcardRule,
    RemoveWildcardRule,
    RemoveWildcardDefinitionOnly,
    DeleteAllMfwRules,
    ImportRules,
    DeleteAllApplicationRules,
    ReplaceApplicationRules,
    DeleteSelectedRule,
    ApplyWildcardMatch,
    SaveAndApplyWildcardMatch,
    ReplaceAdvancedRules
}

/// <summary>Upstream: wildcard matches are applied on the background queue, off the event listener thread.</summary>
public sealed record ApplyWildcardMatchPayload
{
    public string AppPath { get; init; } = string.Empty;
    public string ServiceName { get; init; } = string.Empty;
    public WildcardRule Rule { get; init; } = new();
    /// <summary>The user picked the services of a shared svchost in the popup.</summary>
    public bool ServicesConfirmed { get; init; }
}

public class FirewallTask
{
    public FirewallTaskType TaskType { get; set; }
    public object Payload { get; set; }
    public string Description { get; set; }
    /// <summary>Completed when the task ends: true if it succeeded, false if it failed or never ran.</summary>
    internal TaskCompletionSource<bool>? Completion { get; init; }
    /// <summary>The user asked for this change, so a failure must be shown and not only logged.</summary>
    internal bool ReportFailure { get; init; }

    public FirewallTask(FirewallTaskType taskType, object payload, string description = "Processing...")
    {
        TaskType = taskType;
        Payload = payload;
        Description = description;
    }

    // Generic helper to avoid manual casting to Logic/UI layers
    public T? GetPayload<T>() where T : class
    {
        return Payload as T;
    }
}

// Payload DTOs converted to records for Immutability and built-in ToString() logging
public record ApplyApplicationRulePayload { public List<string> AppPaths { get; init; } = []; public string Action { get; init; } = ""; public string? WildcardSourcePath { get; init; } public string? AutoAllowedPublisher { get; init; } }
public record ApplyServiceRulePayload { public string ServiceName { get; init; } = ""; public string Action { get; init; } = ""; public string? AppPath { get; init; } }
public record ApplyUwpRulePayload { public List<UwpApp> UwpApps { get; init; } = []; public string Action { get; init; } = ""; }
public record DeleteRulesPayload { public List<string> RuleIdentifiers { get; init; } = []; }
public record DeleteAdvancedRulesPayload { public List<AdvancedRuleViewModel> Rules { get; init; } = []; }
public record DeleteAllApplicationRulesPayload { public string AppPath { get; init; } = string.Empty; }
public record ReplaceApplicationRulesPayload
{
    public string AppPath { get; init; } = string.Empty;
    public Directions Directions { get; init; }
    public string Action { get; init; } = string.Empty;
}
public record DeleteSelectedRulePayload { public FirewallRuleSnapshot? Rule { get; init; } }
public record DeleteWildcardRulePayload { public WildcardRule Wildcard { get; init; } = new(); }
public record ProcessPendingConnectionPayload { public PendingConnectionViewModel PendingConnection { get; init; } = new(); public string Decision { get; init; } = ""; public TimeSpan Duration { get; init; } = default; public bool TrustPublisher { get; init; } = false; }
public record ForeignRuleChangePayload { public FirewallRuleChange Change { get; init; } = new(); public bool Acknowledge { get; init; } = true; }
public record AllForeignRuleChangesPayload { public List<FirewallRuleChange> Changes { get; init; } = []; }
internal sealed record ReplaceAdvancedRulesPayload
{
    public IReadOnlyList<AdvancedRuleViewModel> Previous { get; init; } = [];
    public AdvancedRuleViewModel Updated { get; init; } = new();
}
public record CreateAdvancedRulePayload { public AdvancedRuleViewModel ViewModel { get; init; } = new(); public string InterfaceTypes { get; init; } = ""; public string IcmpTypesAndCodes { get; init; } = ""; }
public record SetGroupEnabledStatePayload { public string GroupName { get; init; } = string.Empty; public bool IsEnabled { get; init; } }
public record UpdateWildcardRulePayload { public WildcardRule OldRule { get; init; } = new(); public WildcardRule NewRule { get; init; } = new(); }
public record ImportRulesPayload
{
    public string JsonContent { get; init; } = string.Empty;
    public bool Replace { get; init; }
    internal bool Completed { get; set; }
    internal string? Failure { get; set; }
}

/// <summary>Reserved ownership metadata must never be copied into a permanent rule.</summary>
internal static class TemporaryGrantGuard
{
    internal const string Message = "Temporary allowances cannot be edited, copied or imported as permanent rules. Delete the grant or let it expire.";
    internal static bool IsReserved(string? name, string? description) =>
        name?.StartsWith(TemporaryGrantExpiryDefinition.RulePrefix, StringComparison.OrdinalIgnoreCase) == true ||
        name?.StartsWith("Temp Allow - ", StringComparison.OrdinalIgnoreCase) == true ||
        description?.StartsWith("Minimal Firewall temporary allowance:", StringComparison.OrdinalIgnoreCase) == true;
    internal static bool IsReserved(AdvancedRuleViewModel rule) => IsReserved(rule.Name, rule.Description);
}
