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
    // Exact COM deletion renames a rule before deleting it. Keep the grant's
    // identity recognizable even if the process crashes between those calls.
    internal static (string Name, bool IsTemporaryGrant) DeletionTransactionIdentity(
        FirewallRuleSnapshot rule, Guid transactionId)
    {
        if (rule.IsAllow && rule.Grouping == MFWConstants.MainRuleGroup &&
            rule.Name.StartsWith(RulePrefix, StringComparison.Ordinal) &&
            TryGetIdentity(rule.Name, rule.Description, out Guid grantId))
        {
            string prefix = rule.Name.StartsWith(AllowAllRulePrefix, StringComparison.Ordinal)
                ? AllowAllRulePrefix : RulePrefix;
            return ($"{prefix}Delete-{transactionId:N}{NameSuffix(grantId)}", true);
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
