using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;

namespace MinimalFirewall;

/// <summary>
/// Secure Profile: while Lockdown Mode is on, restores a profile when another program turns its
/// firewall off or sets its default outbound action to Allow. Changes are detected through the
/// backend's change notifications (no polling). It stops, and says so, when another program keeps
/// changing the profile or when the restore does not stick (for example under Group Policy).
/// </summary>
public sealed class SecureProfileGuard : IDisposable
{
    internal const int MaxRestoresPerMinute = 3;

    private readonly IFirewallProfileGuardBackend _backend;
    private readonly UserActivityLogger _logger;
    private readonly Func<DateTime> _utcNow;
    private readonly object _sync = new();
    private readonly Queue<DateTime> _recentRestores = new();
    private readonly System.Threading.Timer _debounce;
    private IDisposable? _watch;
    private HashSet<FirewallProfileKind> _enabledBaseline = [];
    private bool _locked;
    private bool _gaveUp;
    private bool _disposed;

    /// <summary>Raised with a user-facing message after a restore, or when the guard stops.</summary>
    public event Action<string>? Restored;

    public SecureProfileGuard(
        IFirewallProfileGuardBackend backend,
        UserActivityLogger logger,
        Func<DateTime>? utcNow = null)
    {
        _backend = backend ?? throw new ArgumentNullException(nameof(backend));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _utcNow = utcNow ?? (() => DateTime.UtcNow);
        _debounce = new System.Threading.Timer(_ => Check());
    }

    internal bool IsStopped
    {
        get { lock (_sync) { return _gaveUp; } }
    }

    /// <summary>Starts watching the profiles. Safe to call more than once.</summary>
    public void Start(bool locked)
    {
        Expect(locked);

        lock (_sync)
        {
            if (_watch != null || _disposed)
            {
                return;
            }

            _watch = _backend.WatchProfileChanges(ScheduleCheck, ReportWatcherFailure, out int watched);
            if (watched != Enum.GetValues<FirewallProfileKind>().Length)
            {
                _logger.LogDebug($"Secure Profile started only {watched} of 3 profile watchers.");
            }
        }
    }

    /// <summary>
    /// Call before Minimal Firewall changes the Lockdown state itself, so its own change is
    /// never mistaken for an outside one. Also re-arms a guard that had stopped.
    /// </summary>
    public void Expect(bool locked)
    {
        lock (_sync)
        {
            _locked = locked;
            _gaveUp = false;
            _recentRestores.Clear();
            if (locked)
            {
                _enabledBaseline = ReadEnabledProfiles();
            }
        }
    }

    private void ScheduleCheck()
    {
        try
        {
            _debounce.Change(TimeSpan.FromSeconds(1), Timeout.InfiniteTimeSpan);
        }
        catch (ObjectDisposedException)
        {
            // Disposed while a notification was in flight.
        }
    }

    private HashSet<FirewallProfileKind> ReadEnabledProfiles()
    {
        try
        {
            return _backend.ReadProfiles().Where(p => p.FirewallEnabled).Select(p => p.Profile).ToHashSet();
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogException("SecureProfileGuard.ReadEnabledProfiles", ex);
            return [];
        }
    }

    private void ReportWatcherFailure(string profileName)
    {
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _gaveUp = true;
        }

        _logger.LogChange("Secure Profile", $"Stopped monitoring {profileName}");
        Restored?.Invoke(
            $"Secure Profile could not monitor the {profileName} firewall profile. " +
            "Toggle Lockdown Mode after resolving the error.");
    }

    /// <summary>Compares the profiles with the Lockdown state and restores any that drifted.</summary>
    internal void Check()
    {
        string? message = null;

        lock (_sync)
        {
            if (!_locked || _gaveUp || _disposed)
            {
                return;
            }

            try
            {
                var drifted = FindDrift(_backend.ReadProfiles());
                if (drifted.Count == 0)
                {
                    return;
                }

                DateTime now = _utcNow();
                while (_recentRestores.Count > 0 && now - _recentRestores.Peek() >= TimeSpan.FromMinutes(1))
                {
                    _recentRestores.Dequeue();
                }

                string names = string.Join(", ", drifted);

                if (_recentRestores.Count >= MaxRestoresPerMinute - 1)
                {
                    _gaveUp = true;
                    message =
                        $"Another program keeps changing the firewall profile ({names}). " +
                        "Secure Profile stopped restoring it until Lockdown Mode is toggled.";
                    _logger.LogChange("Secure Profile", "Stopped: profile changed repeatedly by another program");
                }
                else
                {
                    foreach (var profile in drifted)
                    {
                        _backend.RestoreProfile(profile, _enabledBaseline.Contains(profile));
                    }

                    var failed = FindDrift(_backend.ReadProfiles());
                    if (failed.Count > 0)
                    {
                        _gaveUp = true;
                        string failedNames = string.Join(", ", failed);
                        message =
                            $"Secure Profile could not restore the firewall profile ({failedNames}). " +
                            "A Group Policy or another security program may be overriding it. " +
                            "Secure Profile stopped until Lockdown Mode is toggled.";
                        _logger.LogChange("Secure Profile", $"Stopped: restoration failed on {failedNames}");
                    }
                    else
                    {
                        _recentRestores.Enqueue(now);
                        message = $"Another program changed the firewall profile ({names}). Lockdown Mode was restored.";
                        _logger.LogChange("Secure Profile", $"Restored Lockdown on {names}");
                    }
                }
            }
            catch (InvalidOperationException ex)
            {
                _logger.LogException("SecureProfileGuard.Check", ex);
            }
        }

        if (message != null)
        {
            Restored?.Invoke(message);
        }
    }

    private List<FirewallProfileKind> FindDrift(IReadOnlyList<FirewallProfileStatus> profiles) =>
        profiles
            .Where(p => !p.OutboundBlocked || (_enabledBaseline.Contains(p.Profile) && !p.FirewallEnabled))
            .Select(p => p.Profile)
            .ToList();

    public void Dispose()
    {
        IDisposable? watch;
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            watch = _watch;
            _watch = null;
        }

        watch?.Dispose();
        _debounce.Dispose();
    }
}
