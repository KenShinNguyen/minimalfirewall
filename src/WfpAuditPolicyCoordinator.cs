using System.Diagnostics;
using System.Text.Json;

namespace MinimalFirewall;

public sealed record WfpAuditSubcategorySnapshot(
    string SubcategoryGuid,
    bool WasFailureAuditingEnabledBeforeApp,
    bool ModifiedByApp);

public sealed record WfpAuditRecoveryState(
    DateTimeOffset CapturedAtUtc,
    IReadOnlyList<WfpAuditSubcategorySnapshot> Subcategories);

public interface IWfpAuditPolicyBackend
{
    bool IsFailureAuditingEnabled(string subcategoryGuid);
    bool SetFailureAuditing(string subcategoryGuid, bool enable);
}

public interface IWfpAuditStateStore
{
    WfpAuditRecoveryState? Load();
    void Save(WfpAuditRecoveryState state);
    void Delete();
}

public sealed class FileWfpAuditStateStore : IWfpAuditStateStore
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private readonly string _stateFilePath;
    private readonly IAppLogger _logger;

    public FileWfpAuditStateStore(string stateFilePath, IAppLogger? logger = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(stateFilePath);
        _stateFilePath = stateFilePath;
        _logger = logger ?? AppLog.Current;
    }

    public WfpAuditRecoveryState? Load()
    {
        if (!File.Exists(_stateFilePath))
        {
            return null;
        }

        try
        {
            string json = File.ReadAllText(_stateFilePath);
            return JsonSerializer.Deserialize<WfpAuditRecoveryState>(json, JsonOptions);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            try
            {
                _logger.Warning(
                    nameof(FileWfpAuditStateStore),
                    $"Failed to load WFP audit recovery state '{Path.GetFileName(_stateFilePath)}'.",
                    ex);
            }
            catch (Exception loggingException)
            {
                TryWriteFallbackDiagnostic(loggingException);
            }

            return null;
        }
    }

    public void Save(WfpAuditRecoveryState state)
    {
        ArgumentNullException.ThrowIfNull(state);

        string? directory = Path.GetDirectoryName(_stateFilePath);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        string json = JsonSerializer.Serialize(state, JsonOptions);
        FileUtility.WriteAllTextAtomic(_stateFilePath, json);
    }

    public void Delete()
    {
        if (File.Exists(_stateFilePath))
        {
            File.Delete(_stateFilePath);
        }
    }

    private static void TryWriteFallbackDiagnostic(Exception exception)
    {
        try
        {
            Debug.WriteLine($"[WFP State Store] Failed to record a recovery-state read error: {exception.Message}");
        }
        catch
        {
            // A broken debug listener must not change the recovery-state read result.
        }
    }
}

public sealed class WfpAuditPolicyCoordinator
{
    private static readonly string[] DefaultSubcategoryGuids =
    [
        WfpAuditPolicyLease.PacketDropSubcategory.ToString("D"),
        WfpAuditPolicyLease.ConnectionSubcategory.ToString("D")
    ];

    private readonly IWfpAuditPolicyBackend _backend;
    private readonly IWfpAuditStateStore _stateStore;
    private readonly IReadOnlyList<string> _subcategoryGuids;

    public WfpAuditPolicyCoordinator(
        IWfpAuditPolicyBackend backend,
        IWfpAuditStateStore stateStore,
        IReadOnlyList<string>? subcategoryGuids = null)
    {
        _backend = backend ?? throw new ArgumentNullException(nameof(backend));
        _stateStore = stateStore ?? throw new ArgumentNullException(nameof(stateStore));
        _subcategoryGuids = subcategoryGuids ?? DefaultSubcategoryGuids;
    }

    public void EnableWithBaselineTracking()
    {
        WfpAuditRecoveryState? existingState = _stateStore.Load();
        if (existingState is not null)
        {
            // Every tracked subcategory must end up enabled, including ones that were already
            // on when the baseline was taken but have since been turned off (GPO refresh,
            // another tool, an older app version). Otherwise Lockdown can never be verified.
            var updated = new List<WfpAuditSubcategorySnapshot>(existingState.Subcategories.Count);
            bool stateChanged = false;
            foreach (WfpAuditSubcategorySnapshot item in existingState.Subcategories)
            {
                if (_backend.IsFailureAuditingEnabled(item.SubcategoryGuid))
                {
                    updated.Add(item);
                    continue;
                }

                WfpAuditSubcategorySnapshot next = item.ModifiedByApp
                    ? item
                    : item with { WasFailureAuditingEnabledBeforeApp = false, ModifiedByApp = true };
                if (!ReferenceEquals(next, item))
                {
                    stateChanged = true;
                }

                updated.Add(next);
            }

            if (stateChanged)
            {
                _stateStore.Save(existingState with { Subcategories = updated });
            }

            foreach (WfpAuditSubcategorySnapshot item in updated)
            {
                if (!_backend.IsFailureAuditingEnabled(item.SubcategoryGuid))
                {
                    EnableOrThrow(item.SubcategoryGuid);
                }
            }

            return;
        }

        var snapshots = new List<WfpAuditSubcategorySnapshot>(_subcategoryGuids.Count);
        bool anyChangeNeeded = false;

        foreach (string guid in _subcategoryGuids)
        {
            bool alreadyEnabled = _backend.IsFailureAuditingEnabled(guid);
            bool needToEnable = !alreadyEnabled;
            anyChangeNeeded |= needToEnable;

            snapshots.Add(new WfpAuditSubcategorySnapshot(
                guid,
                alreadyEnabled,
                needToEnable));
        }

        if (!anyChangeNeeded)
        {
            return;
        }

        // Write-ahead: the baseline is durable before the first OS mutation.
        _stateStore.Save(new WfpAuditRecoveryState(DateTimeOffset.UtcNow, snapshots));

        foreach (WfpAuditSubcategorySnapshot item in snapshots)
        {
            if (item.ModifiedByApp)
            {
                EnableOrThrow(item.SubcategoryGuid);
            }
        }
    }

    private void EnableOrThrow(string subcategoryGuid)
    {
        if (!_backend.SetFailureAuditing(subcategoryGuid, enable: true))
        {
            throw new InvalidOperationException(
                $"Windows refused to enable failure auditing for the Filtering Platform subcategory {subcategoryGuid}. " +
                "Run Minimal Firewall as Administrator and check that no Group Policy or security software locks the audit policy.");
        }
    }

    public void RestoreBaseline()
    {
        WfpAuditRecoveryState? savedState = _stateStore.Load();
        if (savedState is null)
        {
            return;
        }

        foreach (WfpAuditSubcategorySnapshot item in savedState.Subcategories)
        {
            if (item.ModifiedByApp && !item.WasFailureAuditingEnabledBeforeApp)
            {
                if (!_backend.SetFailureAuditing(item.SubcategoryGuid, enable: false))
                {
                    return;
                }
            }
        }

        _stateStore.Delete();
    }
}
