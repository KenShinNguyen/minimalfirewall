using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using NetFwTypeLib;

namespace MinimalFirewall;

/// <summary>
/// Windows side of Secure Profile: COM for the profile state, and registry change
/// notifications on the local policy keys so nothing is polled while nothing changes.
/// </summary>
public sealed class WindowsFirewallProfileGuardBackend : IFirewallProfileGuardBackend
{
    private const string PolicyRoot = @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\";
    private const int RegNotifyChangeLastSet = 0x4;
    private const int RegNotifyThreadAgnostic = 0x10000000;

    private static readonly (FirewallProfileKind Kind, NET_FW_PROFILE_TYPE2_ Type, string Key)[] Profiles =
    [
        (FirewallProfileKind.Domain, NET_FW_PROFILE_TYPE2_.NET_FW_PROFILE2_DOMAIN, "DomainProfile"),
        (FirewallProfileKind.Private, NET_FW_PROFILE_TYPE2_.NET_FW_PROFILE2_PRIVATE, "StandardProfile"),
        (FirewallProfileKind.Public, NET_FW_PROFILE_TYPE2_.NET_FW_PROFILE2_PUBLIC, "PublicProfile"),
    ];

    private static readonly Type? PolicyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");

    [DllImport("advapi32.dll")]
    private static extern int RegNotifyChangeKeyValue(
        SafeRegistryHandle hKey,
        bool watchSubtree,
        int notifyFilter,
        SafeWaitHandle hEvent,
        bool asynchronous);

    public IReadOnlyList<FirewallProfileStatus> ReadProfiles() =>
        WithPolicy(policy => (IReadOnlyList<FirewallProfileStatus>)Profiles
            .Select(p => new FirewallProfileStatus(
                p.Kind,
                policy.FirewallEnabled[p.Type],
                policy.DefaultOutboundAction[p.Type] == NET_FW_ACTION_.NET_FW_ACTION_BLOCK))
            .ToList());

    public void RestoreProfile(FirewallProfileKind profile, bool enableFirewall)
    {
        var type = Profiles.Single(p => p.Kind == profile).Type;
        WithPolicy(policy =>
        {
            if (enableFirewall)
            {
                policy.FirewallEnabled[type] = true;
            }

            policy.DefaultOutboundAction[type] = NET_FW_ACTION_.NET_FW_ACTION_BLOCK;
            return true;
        });
    }

    public IDisposable WatchProfileChanges(Action changed, Action<string> watcherFailed, out int watchedProfiles)
    {
        var watcher = new RegistryWatcher();
        foreach (var profile in Profiles)
        {
            watcher.TryAdd(PolicyRoot + profile.Key, profile.Kind.ToString(), changed, watcherFailed);
        }

        watchedProfiles = watcher.Count;
        return watcher;
    }

    private static T WithPolicy<T>(Func<INetFwPolicy2, T> action)
    {
        if (PolicyType == null)
        {
            throw new InvalidOperationException("Firewall policy type could not be retrieved.");
        }

        INetFwPolicy2? policy = null;
        try
        {
            policy = (INetFwPolicy2)Activator.CreateInstance(PolicyType)!;
            return action(policy);
        }
        catch (COMException ex)
        {
            throw new InvalidOperationException(
                $"{FirewallRuleUpdateErrorMapper.DescribeHResult(ex.HResult)} Details: {ex.Message}", ex);
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new InvalidOperationException(ex.Message, ex);
        }
        finally
        {
            if (policy != null)
            {
                Marshal.ReleaseComObject(policy);
            }
        }
    }

    private sealed class RegistryWatcher : IDisposable
    {
        private readonly object _sync = new();
        private readonly List<(RegistryKey Key, AutoResetEvent Signal, RegisteredWaitHandle Wait)> _watches = [];
        private bool _disposed;

        public int Count
        {
            get { lock (_sync) { return _watches.Count; } }
        }

        public void TryAdd(string path, string name, Action changed, Action<string> failed)
        {
            RegistryKey? key = Registry.LocalMachine.OpenSubKey(path);
            if (key == null)
            {
                return;
            }

            var signal = new AutoResetEvent(false);
            if (!Arm(key, signal))
            {
                key.Dispose();
                signal.Dispose();
                return;
            }

            var wait = ThreadPool.RegisterWaitForSingleObject(
                signal,
                (_, _) =>
                {
                    lock (_sync)
                    {
                        if (_disposed)
                        {
                            return;
                        }
                    }

                    // Notifications are one-shot: re-arm before reporting the change.
                    if (!Arm(key, signal))
                    {
                        failed(name);
                        return;
                    }

                    changed();
                },
                null,
                Timeout.InfiniteTimeSpan,
                executeOnlyOnce: false);

            lock (_sync)
            {
                _watches.Add((key, signal, wait));
            }
        }

        private static bool Arm(RegistryKey key, AutoResetEvent signal)
        {
            try
            {
                return RegNotifyChangeKeyValue(
                    key.Handle,
                    false,
                    RegNotifyChangeLastSet | RegNotifyThreadAgnostic,
                    signal.SafeWaitHandle,
                    true) == 0;
            }
            catch (ObjectDisposedException)
            {
                return false;
            }
        }

        public void Dispose()
        {
            List<(RegistryKey Key, AutoResetEvent Signal, RegisteredWaitHandle Wait)> watches;
            lock (_sync)
            {
                if (_disposed)
                {
                    return;
                }

                _disposed = true;
                watches = [.. _watches];
                _watches.Clear();
            }

            foreach (var (key, signal, wait) in watches)
            {
                using var completed = new ManualResetEvent(false);
                if (wait.Unregister(completed))
                {
                    completed.WaitOne();
                }

                key.Dispose();
                signal.Dispose();
            }
        }
    }
}
