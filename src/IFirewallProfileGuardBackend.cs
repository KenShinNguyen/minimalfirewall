using System;
using System.Collections.Generic;

namespace MinimalFirewall;

public enum FirewallProfileKind
{
    Domain,
    Private,
    Public
}

/// <summary>COM-free state of one firewall profile.</summary>
public sealed record FirewallProfileStatus(FirewallProfileKind Profile, bool FirewallEnabled, bool OutboundBlocked);

/// <summary>Reads, restores and watches the per-profile firewall state for Secure Profile.</summary>
public interface IFirewallProfileGuardBackend
{
    /// <summary>The state of every profile. Throws <see cref="InvalidOperationException"/> when it cannot be read.</summary>
    IReadOnlyList<FirewallProfileStatus> ReadProfiles();

    /// <summary>
    /// Sets the profile's default outbound action to Block, and turns its firewall on when
    /// <paramref name="enableFirewall"/> is true. Throws <see cref="InvalidOperationException"/> on failure.
    /// </summary>
    void RestoreProfile(FirewallProfileKind profile, bool enableFirewall);

    /// <summary>
    /// Calls <paramref name="changed"/> whenever a profile's local policy changes, and
    /// <paramref name="watcherFailed"/> with the profile name if a watcher stops. Returns the
    /// number of profiles watched; dispose the result to stop.
    /// </summary>
    IDisposable WatchProfileChanges(Action changed, Action<string> watcherFailed, out int watchedProfiles);
}
