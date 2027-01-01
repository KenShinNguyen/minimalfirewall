namespace MinimalFirewall
{
    /// <summary>
    /// A blocked svchost.exe connection carries every service that runs in that process. Windows'
    /// event does not say which one connected, so a decision may not silently apply to all of them:
    /// with ~20 services in one host a single "Allow" used to open them all.
    /// </summary>
    public static class SharedServiceHost
    {
        /// <summary>The service names; none when the text is empty or the "unknown" placeholder.</summary>
        public static IReadOnlyList<string> SplitServices(string? serviceName) =>
            string.IsNullOrWhiteSpace(serviceName) || serviceName.Trim().Equals(UnknownService, StringComparison.OrdinalIgnoreCase)
                ? []
                : serviceName.Split([',', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToArray();

        /// <summary>Placeholder the event listener uses when svchost's services could not be read.</summary>
        public const string UnknownService = "Unknown Service";

        public static bool IsServiceHost(string? appPath)
        {
            if (string.IsNullOrWhiteSpace(appPath))
            {
                return false;
            }

            // Windows paths; split by hand so the check behaves the same on every OS.
            string trimmed = appPath.Trim();
            string fileName = trimmed[(trimmed.LastIndexOfAny(['\\', '/']) + 1)..];
            return fileName.Equals("svchost.exe", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// Services an automatic rule (one the user did not decide on in a popup, such as a
        /// wildcard match) may be created for. For svchost that is exactly one known service, or the
        /// services the user picked; anything else would open the whole host. Empty = do not create
        /// a rule automatically. Other programs return their services unchanged.
        /// </summary>
        public static IReadOnlyList<string> ServicesForAutomaticRule(string? appPath, string? serviceName, bool servicesConfirmed = false)
        {
            var services = SplitServices(serviceName);
            if (!IsServiceHost(appPath))
            {
                return services;
            }

            if (services.Count == 0 || services.Contains("*"))
            {
                return [];
            }

            return services.Count == 1 || servicesConfirmed ? services : [];
        }

        /// <summary>An svchost.exe whose services could not be read.</summary>
        public static bool HasUnknownServices(PendingConnectionViewModel pending) =>
            IsServiceHost(pending.AppPath) && SplitServices(pending.ServiceName).Count == 0;

        public static bool HostsSeveralServices(PendingConnectionViewModel pending) =>
            SplitServices(pending.ServiceName).Count > 1;

        /// <summary>Entry of the service list that stands for every service acting for the signed-in account.</summary>
        public const string AccountChoice = "My Windows account (services that act for me)";

        /// <summary>
        /// What the user can decide for; empty when there is nothing to choose. The account is only
        /// offered when Windows ignored a rule for the service name.
        /// </summary>
        public static IReadOnlyList<string> Choices(PendingConnectionViewModel pending, bool offerAccount = true)
        {
            string[] services = [.. SplitServices(pending.ServiceName).Order(StringComparer.OrdinalIgnoreCase)];
            if (offerAccount && pending.ServiceRuleIgnored)
            {
                return [AccountChoice, .. services];
            }

            return services.Length > 1 ? services : [];
        }

        /// <summary>
        /// Narrows the pending connection to what the user picked and marks the choice as
        /// made. An empty choice leaves it unchanged and returns false.
        /// </summary>
        public static bool ApplyChoice(PendingConnectionViewModel pending, IReadOnlyCollection<string> chosen)
        {
            ArgumentNullException.ThrowIfNull(pending);
            if (chosen is null || chosen.Count == 0)
            {
                return false;
            }

            string[] services = [.. chosen.Where(choice => choice != AccountChoice)];
            pending.AccountChosen = services.Length < chosen.Count;
            pending.ServicesConfirmed = services.Length > 0;
            if (pending.ServicesConfirmed)
            {
                pending.ServiceName = string.Join(", ", services);
            }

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
