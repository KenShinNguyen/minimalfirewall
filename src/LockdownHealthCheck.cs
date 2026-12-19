namespace MinimalFirewall
{
    /// <summary>What Windows itself reports about network access (Network List Manager).</summary>
    public enum NetworkConnectivity
    {
        Unknown,
        None,
        LocalOnly,
        Internet,
    }

    public interface INetworkConnectivityReader
    {
        NetworkConnectivity Read();
    }

    /// <summary>
    /// Reads the connectivity Windows already knows (the state behind the "No Internet" tray icon)
    /// from the Network List Manager. It sends nothing over the network, so Minimal Firewall keeps
    /// its promise of making no connections of its own.
    /// </summary>
    internal sealed class WindowsNetworkConnectivityReader : INetworkConnectivityReader
    {
        private static readonly Guid NetworkListManagerClsid = new("DCB00C01-570F-4A9B-8D69-199FDBA5723B");

        // NLM_CONNECTIVITY flags
        private const int Ipv4Subnet = 0x10;
        private const int Ipv4LocalNetwork = 0x20;
        private const int Ipv4Internet = 0x40;
        private const int Ipv6Subnet = 0x100;
        private const int Ipv6LocalNetwork = 0x200;
        private const int Ipv6Internet = 0x400;

        public NetworkConnectivity Read()
        {
            try
            {
                Type? type = Type.GetTypeFromCLSID(NetworkListManagerClsid);
                if (type == null)
                {
                    return NetworkConnectivity.Unknown;
                }

                dynamic? manager = Activator.CreateInstance(type);
                if (manager == null)
                {
                    return NetworkConnectivity.Unknown;
                }

                int flags = (int)manager.GetConnectivity();
                return FromFlags(flags);
            }
            catch (Exception ex) when (ex is System.Runtime.InteropServices.COMException or InvalidCastException or
                                           Microsoft.CSharp.RuntimeBinder.RuntimeBinderException or
                                           PlatformNotSupportedException or TypeLoadException or
                                           UnauthorizedAccessException)
            {
                AppLog.Current.Warning("LockdownHealthCheck", $"Could not read Windows network status: {ex.Message}");
                return NetworkConnectivity.Unknown;
            }
        }

        internal static NetworkConnectivity FromFlags(int flags)
        {
            if ((flags & (Ipv4Internet | Ipv6Internet)) != 0)
            {
                return NetworkConnectivity.Internet;
            }

            if ((flags & (Ipv4Subnet | Ipv4LocalNetwork | Ipv6Subnet | Ipv6LocalNetwork)) != 0)
            {
                return NetworkConnectivity.LocalOnly;
            }

            return NetworkConnectivity.None;
        }
    }

    public enum LockdownHealthStatus
    {
        /// <summary>Every rule could be read and is live, and Windows' network status is known and fine.</summary>
        Healthy,

        /// <summary>A rule is missing or changed, or Internet access was lost.</summary>
        Unhealthy,

        /// <summary>Nothing wrong was found, but something could not be checked.</summary>
        Indeterminate,
    }

    public sealed record LockdownHealthReport(
        IReadOnlyList<string> InactiveRules,
        NetworkConnectivity Before,
        NetworkConnectivity After,
        int UnverifiedRules = 0)
    {
        /// <summary>Internet access was there before Lockdown and is gone afterwards.</summary>
        public bool LostInternet =>
            Before == NetworkConnectivity.Internet &&
            After is NetworkConnectivity.LocalOnly or NetworkConnectivity.None;

        public bool HasProblem => InactiveRules.Count > 0 || LostInternet;

        /// <summary>
        /// "No problem found" is only Healthy when everything could be checked: an unreadable rule
        /// or an unknown network status leaves the result Indeterminate.
        /// </summary>
        public LockdownHealthStatus Status =>
            HasProblem ? LockdownHealthStatus.Unhealthy
            : UnverifiedRules > 0 || After != NetworkConnectivity.Internet ? LockdownHealthStatus.Indeterminate
            : LockdownHealthStatus.Healthy;

        public string Describe()
        {
            var lines = new List<string>();
            if (InactiveRules.Count > 0)
            {
                lines.Add("These Minimal Firewall system rules are missing or not active:");
                lines.AddRange(InactiveRules.Select(name => "  \u2022 " + name));
            }

            if (LostInternet)
            {
                lines.Add(After == NetworkConnectivity.None
                    ? "Windows reported Internet access before Lockdown and no network at all afterwards."
                    : "Windows reported Internet access before Lockdown and only local network access afterwards.");
            }

            if (!LostInternet && After is NetworkConnectivity.LocalOnly or NetworkConnectivity.None)
            {
                lines.Add("Windows does not report Internet access. There is no prior Internet reading to attribute this to Lockdown.");
            }

            if (UnverifiedRules > 0)
            {
                lines.Add($"{UnverifiedRules} system rule(s) could not be read.");
            }

            if (After == NetworkConnectivity.Unknown)
            {
                lines.Add("Windows' network status could not be read.");
            }

            return string.Join("\n", lines);
        }
    }

    /// <summary>
    /// Runs after Lockdown is turned on (and at startup while it is on): checks that the system
    /// rules Windows needs are really active and that Windows did not lose Internet access.
    /// Windows updates its connectivity state on its own schedule, so the check repeats a few
    /// times. It only reports; the user decides whether to turn Lockdown off.
    /// </summary>
    public static class LockdownHealthCheck
    {
        /// <summary>Waits before each reading: about 10 s, 40 s and 100 s after Lockdown turned on.</summary>
        public static readonly IReadOnlyList<TimeSpan> DefaultSchedule =
            [TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(60)];

        public static Task<LockdownHealthReport?> RunAsync(
            NetworkConnectivity before,
            Func<IReadOnlyList<string>> findInactiveRules,
            INetworkConnectivityReader connectivityReader,
            TimeSpan delay,
            Func<bool> isStillLockedDown,
            CancellationToken token = default)
            => RunAsync(before, findInactiveRules, connectivityReader, [delay], isStillLockedDown, token);

        /// <summary>
        /// Reads the state after each wait in <paramref name="schedule"/>. Returns the first
        /// Unhealthy report, or null when none was found (the final state is logged: Healthy or
        /// Indeterminate, never "passed" for something that could not be checked).
        /// </summary>
        public static async Task<LockdownHealthReport?> RunAsync(
            NetworkConnectivity before,
            Func<IReadOnlyList<string>> findInactiveRules,
            INetworkConnectivityReader connectivityReader,
            IReadOnlyList<TimeSpan> schedule,
            Func<bool> isStillLockedDown,
            CancellationToken token = default,
            Func<int>? countUnverifiedRules = null)
        {
            ArgumentNullException.ThrowIfNull(findInactiveRules);
            ArgumentNullException.ThrowIfNull(connectivityReader);
            ArgumentNullException.ThrowIfNull(schedule);
            ArgumentNullException.ThrowIfNull(isStillLockedDown);

            LockdownHealthReport? last = null;
            IReadOnlyList<TimeSpan> waits = schedule.Count > 0 ? schedule : new[] { TimeSpan.Zero };
            foreach (var delay in waits)
            {
                if (delay > TimeSpan.Zero)
                {
                    await Task.Delay(delay, token).ConfigureAwait(false);
                }

                if (token.IsCancellationRequested || !isStillLockedDown())
                {
                    return null;
                }

                last = new LockdownHealthReport(
                    findInactiveRules(),
                    before,
                    connectivityReader.Read(),
                    countUnverifiedRules?.Invoke() ?? 0);

                if (last.Status == LockdownHealthStatus.Unhealthy)
                {
                    AppLog.Current.Warning("LockdownHealthCheck", "Unhealthy: " + last.Describe().Replace('\n', ' '));
                    return last;
                }
            }

            if (last?.Status == LockdownHealthStatus.Healthy)
            {
                AppLog.Current.Info("LockdownHealthCheck", $"Healthy (network before: {last.Before}, after: {last.After}).");
            }
            else if (last != null)
            {
                AppLog.Current.Warning("LockdownHealthCheck", "Indeterminate: " + last.Describe().Replace('\n', ' '));
            }

            return null;
        }
    }
}
