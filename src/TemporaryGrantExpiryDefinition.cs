using System.Globalization;
using System.IO;
using System.Text;
using System.Xml.Linq;

namespace MinimalFirewall;

// Only generated identities and a UTC expiry enter the protected machine cleanup task.
internal static class TemporaryGrantExpiryDefinition
{
    internal const string SystemSid = "S-1-5-18";
    internal const string RulePrefix = "MFW - Temp Allow - ";
    internal const string AllowAllRulePrefix = RulePrefix + "All Outbound - ";
    internal static string TaskName(Guid id) => $"Minimal Firewall Temporary Rule {id:N}";
    internal static string NameSuffix(Guid id) => $" [{id:N}]";
    internal static bool HasMatchingIdentity(string name, string description)
        => TryGetIdentity(name, description, out _);

    private static bool TryGetIdentity(string name, string description, out Guid id)
    {
        id = default;
        // The GUID in the display name and in the marker must agree after a restart.
        int start = name.LastIndexOf(" [", StringComparison.Ordinal);
        return start >= 0 && name.EndsWith(']') &&
            Guid.TryParseExact(name.AsSpan(start + 2, name.Length - start - 3), "N", out id) &&
            description == Marker(id);
    }
    internal static bool IsOwnedRule(FirewallRuleSnapshot rule)
        => rule.IsAllow && rule.Grouping == MFWConstants.MainRuleGroup &&
           rule.LocalAppPackageId.Length == 0 &&
           rule.Name.StartsWith(RulePrefix, StringComparison.Ordinal) &&
           (HasMatchingIdentity(rule.Name, rule.Description) ||
            TryGetLegacyIdentity(rule, out _, out _, out _));

    // Recognize only the exact names and native shape emitted by the previous
    // app/service/endpoint/allow-all creation paths. "Temp Allow" alone is not ownership.
    private static bool TryGetLegacyIdentity(FirewallRuleSnapshot rule, out int offset, out int length,
        out string format)
    {
        offset = length = 0;
        format = "D";
        if (!rule.IsAllow || rule.Grouping != MFWConstants.MainRuleGroup ||
            rule.LocalAppPackageId.Length != 0 || !rule.Name.StartsWith(RulePrefix, StringComparison.Ordinal))
            return false;

        if (rule.Direction is not (1 or 2)) return false;
        string direction = rule.Direction == 1 ? "In" : "Out";
        string prefix;
        string suffix = "";

        if (rule.Description == "Temporarily allows all outbound traffic.")
        {
            if (rule.Direction != 2 || rule.Protocol != 256 ||
                rule.ApplicationName.Length != 0 || rule.ServiceName.Length != 0 ||
                rule.LocalAddresses != "*" || rule.RemoteAddresses != "*")
                return false;
            prefix = AllowAllRulePrefix;
            format = "N";
        }
        else if (rule.Description == "Temporarily allowed by Minimal Firewall.")
        {
            if (rule.ApplicationName.Length == 0 || rule.ServiceName.Length != 0 || rule.Protocol != 256)
                return false;
            // Legacy app display names used the executable basename and incoming/outgoing
            // connection direction; accept the earlier inbound/outbound spelling as well.
            string appName = Path.GetFileNameWithoutExtension(rule.ApplicationName.Replace('\\', '/'));
            if (appName.Length == 0) return false;
            prefix = RulePrefix + appName + (rule.Direction == 1 ? " - Incoming - " : " - Outgoing - ");
            if (!rule.Name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                prefix = RulePrefix + appName + " - " + direction + "bound - ";
        }
        else if (rule.Description == "Limited to one remote address because the Windows service was unknown.")
        {
            if (rule.ServiceName.Length != 0 ||
                !Path.GetFileName(rule.ApplicationName.Replace('\\', '/')).Equals("svchost.exe", StringComparison.OrdinalIgnoreCase) ||
                rule.RemoteAddresses.Length == 0 || rule.RemoteAddresses == "*")
                return false;
            prefix = RulePrefix + "svchost - " + direction + " - ";
        }
        else if (rule.Description.Length == 0 && rule.ServiceName.Length > 0)
        {
            if (rule.Protocol is not (6 or 17)) return false;
            prefix = RulePrefix + rule.ServiceName + " - " + direction + " - ";
            suffix = rule.Protocol == 6 ? " - TCP" : " - UDP";
        }
        else
        {
            return false;
        }

        if (!rule.Name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ||
            !rule.Name.EndsWith(suffix, StringComparison.Ordinal))
            return false;
        offset = prefix.Length;
        length = rule.Name.Length - offset - suffix.Length;
        return length == (format == "N" ? 32 : 36) &&
               Guid.TryParseExact(rule.Name.AsSpan(offset, length), format, out _);
    }

    // Exact COM deletion renames a rule before deleting it. Keep the grant's
    // identity recognizable even if the process crashes between those calls.
    internal static (string Name, bool IsTemporaryGrant) DeletionTransactionIdentity(
        FirewallRuleSnapshot rule, Guid transactionId)
    {
        if (IsOwnedRule(rule) && TryGetIdentity(rule.Name, rule.Description, out Guid grantId))
        {
            string prefix = rule.Name.StartsWith(AllowAllRulePrefix, StringComparison.Ordinal)
                ? AllowAllRulePrefix : RulePrefix;
            return ($"{prefix}Delete-{transactionId:N}{NameSuffix(grantId)}", true);
        }

        if (TryGetLegacyIdentity(rule, out int offset, out int length, out string format))
        {
            // The pre-scheduler rules still use their original rollback behavior. If
            // the process dies while renamed, startup recognizes the replacement GUID
            // in exactly the old name shape and treats it as an untracked orphan.
            return (rule.Name[..offset] + transactionId.ToString(format) + rule.Name[(offset + length)..], false);
        }

        return ($"MFW-Delete-{transactionId:N}", false);
    }

    internal static string Marker(Guid id) => $"Minimal Firewall temporary allowance: {id:N}";

    internal static string BuildTaskXml(Guid grantId, DateTime expiryUtc)
    {
        if (expiryUtc.Kind != DateTimeKind.Utc) throw new ArgumentException("UTC deadline required.", nameof(expiryUtc));
        string taskName = TaskName(grantId);
        string script = BuildCleanupScript(taskName, grantId, expiryUtc);
        string arguments = "-NoLogo -NoProfile -NonInteractive -EncodedCommand " +
            Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
        string powerShell = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        // Round up so the first run never checks the deadline a fraction of a
        // second early and defers cleanup until the first retry.
        long fractionalSecond = expiryUtc.Ticks % TimeSpan.TicksPerSecond;
        DateTime triggerUtc = fractionalSecond == 0
            ? expiryUtc : expiryUtc.AddTicks(TimeSpan.TicksPerSecond - fractionalSecond);
        string boundary = triggerUtc.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
        return $"""
            <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
              <Triggers>
                <TimeTrigger>
                  <Repetition><Interval>PT1M</Interval></Repetition>
                  <StartBoundary>{boundary}</StartBoundary>
                </TimeTrigger>
                <BootTrigger />
              </Triggers>
              <Principals>
                <Principal id="System"><UserId>{SystemSid}</UserId><RunLevel>HighestAvailable</RunLevel></Principal>
              </Principals>
              <Settings>
                <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
                <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
                <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
                <StartWhenAvailable>true</StartWhenAvailable>
                <ExecutionTimeLimit>PT1M</ExecutionTimeLimit>
              </Settings>
              <Actions Context="System">
                <Exec>
                  <Command>{new XText(powerShell)}</Command>
                  <Arguments>{arguments}</Arguments>
                  <WorkingDirectory>{new XText(Environment.SystemDirectory)}</WorkingDirectory>
                </Exec>
              </Actions>
            </Task>
            """;
    }

    private static string BuildCleanupScript(string taskName, Guid grantId, DateTime expiryUtc)
    {
        // Only fixed strings, a generated GUID and a timestamp go into this
        // SYSTEM task. It does not run the app or read a user-writable file.
        return $$"""
            $ErrorActionPreference = 'Stop'
            if ([DateTime]::UtcNow.Ticks -lt {{expiryUtc.Ticks.ToString(CultureInfo.InvariantCulture)}}) { exit 0 }
            $mutex = $null
            $locked = $false
            $mutexStateKnown = $true
            try {
                try {
                    if ([Threading.Mutex]::TryOpenExisting('Global\{{taskName}}', [ref]$mutex)) {
                        try { $locked = $mutex.WaitOne(0) }
                        catch [Threading.AbandonedMutexException] { $locked = $true }
                    }
                }
                catch { $mutexStateKnown = $false }
                Import-Module "$PSHOME\Modules\NetSecurity\NetSecurity.psd1"
                function Get-GrantRules {
                    Get-NetFirewallRule -PolicyStore PersistentStore -All | Where-Object {
                        $_.Action -eq 'Allow' -and $_.Group -eq '{{MFWConstants.MainRuleGroup}}' -and
                        $_.DisplayName.StartsWith('{{RulePrefix}}') -and
                        $_.DisplayName.EndsWith('{{NameSuffix(grantId)}}') -and
                        $_.Description -eq '{{Marker(grantId)}}'
                    }
                }
                $rules = @(Get-GrantRules)
                if ($rules.Count -gt 0) {
                    Remove-NetFirewallRule -InputObject $rules -Confirm:$false
                }
                # Keep checking briefly after expiry in case a native write
                # submitted before an abrupt process exit is still settling.
                # A stalled UI must not block expiry or cause us to stop retrying.
                if (!$mutexStateKnown -or ($null -ne $mutex -and !$locked)) { exit 0 }
                if ([DateTime]::UtcNow.Ticks -lt ({{expiryUtc.Ticks.ToString(CultureInfo.InvariantCulture)}} + [TimeSpan]::FromMinutes(5).Ticks)) { exit 0 }
                # Verify the actual store, not just completion of a remove call.
                # Leave the task registered on any uncertainty so it runs again.
                if (@(Get-GrantRules).Count -ne 0) { exit 0 }
                $scheduler = New-Object -ComObject 'Schedule.Service'
                $scheduler.Connect()
                $scheduler.GetFolder('\').DeleteTask('{{taskName}}', 0)
            }
            finally {
                if ($locked) { $mutex.ReleaseMutex() }
                if ($null -ne $mutex) { $mutex.Dispose() }
            }
            """;
    }
}
