using System;
using System.Collections.Generic;
using System.Linq;
using Xunit;

namespace MinimalFirewall.Tests;

/// <summary>Coverage for Secure Profile, ported from upstream PR #203.</summary>
public sealed class SecureProfileGuardTests
{
    [Fact]
    public void Check_RestoresOutboundBlockAndBaselineEnabledProfiles()
    {
        var backend = new FakeProfileBackend();
        using var guard = Create(backend, out var messages);
        guard.Start(locked: true);

        backend.Set(FirewallProfileKind.Public, enabled: false, blocked: false);
        guard.Check();

        Assert.All(backend.Profiles.Values, p => Assert.True(p.FirewallEnabled && p.OutboundBlocked));
        Assert.Equal(new[] { (FirewallProfileKind.Public, true) }, backend.Restores);
        Assert.Contains("Lockdown Mode was restored", Assert.Single(messages));
    }

    [Fact]
    public void Check_DoesNotTurnOnAProfileThatWasOffWhenLockdownStarted()
    {
        var backend = new FakeProfileBackend();
        backend.Set(FirewallProfileKind.Domain, enabled: false, blocked: true);
        using var guard = Create(backend, out _);
        guard.Start(locked: true);

        backend.Set(FirewallProfileKind.Domain, enabled: false, blocked: false);
        guard.Check();

        Assert.Equal(new[] { (FirewallProfileKind.Domain, false) }, backend.Restores);
        Assert.False(backend.Profiles[FirewallProfileKind.Domain].FirewallEnabled);
        Assert.True(backend.Profiles[FirewallProfileKind.Domain].OutboundBlocked);
    }

    [Fact]
    public void Check_DoesNothingWhileUnlocked()
    {
        var backend = new FakeProfileBackend();
        using var guard = Create(backend, out var messages);
        guard.Start(locked: false);

        backend.Set(FirewallProfileKind.Private, enabled: true, blocked: false);
        guard.Check();

        Assert.Empty(backend.Restores);
        Assert.Empty(messages);
    }

    [Fact]
    public void Check_StopsWhenTheRestoreDoesNotStick()
    {
        var backend = new FakeProfileBackend { IgnoreRestores = true };
        using var guard = Create(backend, out var messages);
        guard.Start(locked: true);

        backend.Set(FirewallProfileKind.Private, enabled: true, blocked: false);
        guard.Check();
        guard.Check();

        Assert.True(guard.IsStopped);
        Assert.Single(backend.Restores);
        Assert.Contains("Group Policy", Assert.Single(messages));
    }

    [Fact]
    public void Check_StopsWhenAnotherProgramKeepsChangingTheProfile()
    {
        var backend = new FakeProfileBackend();
        var now = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        var messages = new List<string>();
        using var guard = new SecureProfileGuard(backend, new UserActivityLogger(), () => now);
        guard.Restored += messages.Add;
        guard.Start(locked: true);

        for (int i = 0; i < SecureProfileGuard.MaxRestoresPerMinute; i++)
        {
            backend.Set(FirewallProfileKind.Public, enabled: true, blocked: false);
            guard.Check();
            now = now.AddSeconds(10);
        }

        Assert.True(guard.IsStopped);
        Assert.Equal(SecureProfileGuard.MaxRestoresPerMinute - 1, backend.Restores.Count);
        Assert.Contains("keeps changing", messages[^1]);
    }

    [Fact]
    public void Check_RestoresAgainOnceTheRateWindowPasses()
    {
        var backend = new FakeProfileBackend();
        var now = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        using var guard = new SecureProfileGuard(backend, new UserActivityLogger(), () => now);
        guard.Start(locked: true);

        for (int i = 0; i < 5; i++)
        {
            backend.Set(FirewallProfileKind.Public, enabled: true, blocked: false);
            guard.Check();
            now = now.AddMinutes(1);
        }

        Assert.False(guard.IsStopped);
        Assert.Equal(5, backend.Restores.Count);
    }

    [Fact]
    public void Expect_RearmsAStoppedGuard()
    {
        var backend = new FakeProfileBackend { IgnoreRestores = true };
        using var guard = Create(backend, out _);
        guard.Start(locked: true);
        backend.Set(FirewallProfileKind.Public, enabled: true, blocked: false);
        guard.Check();
        Assert.True(guard.IsStopped);

        backend.IgnoreRestores = false;
        guard.Expect(locked: true);
        guard.Check();

        Assert.False(guard.IsStopped);
        Assert.True(backend.Profiles[FirewallProfileKind.Public].OutboundBlocked);
    }

    [Fact]
    public void WatcherFailure_StopsAndReports()
    {
        var backend = new FakeProfileBackend();
        using var guard = Create(backend, out var messages);
        guard.Start(locked: true);

        backend.FailWatcher("Private");

        Assert.True(guard.IsStopped);
        Assert.Contains("Private", Assert.Single(messages));
    }

    [Fact]
    public void Dispose_StopsTheWatcher()
    {
        var backend = new FakeProfileBackend();
        var guard = Create(backend, out _);
        guard.Start(locked: true);

        guard.Dispose();

        Assert.True(backend.WatchDisposed);
    }

    private static SecureProfileGuard Create(FakeProfileBackend backend, out List<string> messages)
    {
        var received = new List<string>();
        var guard = new SecureProfileGuard(backend, new UserActivityLogger());
        guard.Restored += received.Add;
        messages = received;
        return guard;
    }

    private sealed class FakeProfileBackend : IFirewallProfileGuardBackend
    {
        private Action<string>? _failed;

        public Dictionary<FirewallProfileKind, FirewallProfileStatus> Profiles { get; } =
            Enum.GetValues<FirewallProfileKind>().ToDictionary(p => p, p => new FirewallProfileStatus(p, true, true));

        public List<(FirewallProfileKind, bool)> Restores { get; } = [];
        public bool IgnoreRestores { get; set; }
        public bool WatchDisposed { get; private set; }

        public void Set(FirewallProfileKind profile, bool enabled, bool blocked) =>
            Profiles[profile] = new FirewallProfileStatus(profile, enabled, blocked);

        public void FailWatcher(string name) => _failed?.Invoke(name);

        public IReadOnlyList<FirewallProfileStatus> ReadProfiles() => Profiles.Values.ToList();

        public void RestoreProfile(FirewallProfileKind profile, bool enableFirewall)
        {
            Restores.Add((profile, enableFirewall));
            if (IgnoreRestores)
            {
                return;
            }

            var current = Profiles[profile];
            Profiles[profile] = current with
            {
                FirewallEnabled = current.FirewallEnabled || enableFirewall,
                OutboundBlocked = true
            };
        }

        public IDisposable WatchProfileChanges(Action changed, Action<string> watcherFailed, out int watchedProfiles)
        {
            _failed = watcherFailed;
            watchedProfiles = 3;
            return new Watch(this);
        }

        private sealed class Watch(FakeProfileBackend owner) : IDisposable
        {
            public void Dispose() => owner.WatchDisposed = true;
        }
    }
}
