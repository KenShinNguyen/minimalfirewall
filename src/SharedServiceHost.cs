namespace MinimalFirewall
{
    /// <summary>
    /// A blocked svchost.exe connection carries every service that runs in that process. Windows'
    /// event does not say which one connected, so a decision may not silently apply to all of them:
    /// with ~20 services in one host a single "Allow" used to open them all.
    /// </summary>
    public static class SharedServiceHost
    {
        public static IReadOnlyList<string> SplitServices(string? serviceName) =>
            string.IsNullOrWhiteSpace(serviceName)
                ? []
                : serviceName.Split([',', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToArray();

        public static bool HostsSeveralServices(PendingConnectionViewModel pending) =>
            SplitServices(pending.ServiceName).Count > 1;

        /// <summary>
        /// Narrows the pending connection to the services the user picked and marks the choice as
        /// made. An empty choice leaves it unchanged and returns false.
        /// </summary>
        public static bool ApplyChoice(PendingConnectionViewModel pending, IReadOnlyCollection<string> chosen)
        {
            ArgumentNullException.ThrowIfNull(pending);
            if (chosen is null || chosen.Count == 0)
            {
                return false;
            }

            pending.ServiceName = string.Join(", ", chosen);
            pending.ServicesConfirmed = true;
            return true;
        }

        /// <summary>
        /// Decisions that create rules need the user's choice of services when one process hosts
        /// several; returns the services a rule may be created for (none = refuse).
        /// </summary>
        public static IReadOnlyList<string> ServicesForDecision(PendingConnectionViewModel pending)
        {
            var services = SplitServices(pending.ServiceName);
            return services.Count > 1 && !pending.ServicesConfirmed ? [] : services;
        }
    }
}
