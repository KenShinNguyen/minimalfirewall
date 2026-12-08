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

    public sealed record LockdownHealthReport(
        IReadOnlyList<string> InactiveRules,
        NetworkConnectivity Before,
        NetworkConnectivity After)
    {
        /// <summary>Internet access was there before Lockdown and is gone afterwards.</summary>
        public bool LostInternet =>
            Before == NetworkConnectivity.Internet &&
            After is NetworkConnectivity.LocalOnly or NetworkConnectivity.None;

        public bool HasProblem => InactiveRules.Count > 0 || LostInternet;

        public string Describe()
        {
            var lines = new List<string>();
            if (InactiveRules.Count > 0)
            {
                lines.Add("These Minimal Firewall system rules are missing or not active:");
                lines.AddRange(InactiveRules.Select(name => "  • " + name));
            }

            if (LostInternet)
            {
                lines.Add(After == NetworkConnectivity.None
                    ? "Windows reported Internet access before Lockdown and no network at all afterwards."
                    : "Windows reported Internet access before Lockdown and only local network access afterwards.");
            }

            return string.Join("\n", lines);
        }
    }

    /// <summary>
    /// Runs after Lockdown is turned on (and at startup while it is on): checks that the system
    /// rules Windows needs are really active and that Windows did not lose Internet access.
    /// It only reports; the user decides whether to turn Lockdown off.
    /// </summary>
    public static class LockdownHealthCheck
    {
        public static async Task<LockdownHealthReport?> RunAsync(
            NetworkConnectivity before,
            Func<IReadOnlyList<string>> findInactiveRules,
            INetworkConnectivityReader connectivityReader,
            TimeSpan delay,
            Func<bool> isStillLockedDown,
            CancellationToken token = default)
        {
            ArgumentNullException.ThrowIfNull(findInactiveRules);
            ArgumentNullException.ThrowIfNull(connectivityReader);
            ArgumentNullException.ThrowIfNull(isStillLockedDown);

            // Windows updates its connectivity state on its own schedule; give it time to notice.
            if (delay > TimeSpan.Zero)
            {
                await Task.Delay(delay, token).ConfigureAwait(false);
            }

            if (token.IsCancellationRequested || !isStillLockedDown())
            {
                return null;
            }

            var report = new LockdownHealthReport(
                findInactiveRules(),
                before,
                connectivityReader.Read());

            if (report.HasProblem)
            {
                AppLog.Current.Warning("LockdownHealthCheck", report.Describe().Replace('\n', ' '));
                return report;
            }

            AppLog.Current.Info("LockdownHealthCheck", $"Lockdown check passed (network before: {report.Before}, after: {report.After}).");
            return null;
        }
    }
}
