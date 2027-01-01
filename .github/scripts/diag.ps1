# Minimal Firewall: find out why Windows refuses to delete rules (0x800700B7).
# Run in Windows PowerShell as administrator, with Minimal Firewall closed.
# Changes one thing only: deletes the orphaned rule "MFW - RazerCortex" if its program is missing.
param([string]$Test = 'MFW - RazerCortex')
$out = New-Object System.Collections.Generic.List[string]
function Say($t) { $out.Add([string]$t); Write-Host $t }
function Err($e) { $x = $e.Exception; while ($x.InnerException) { $x = $x.InnerException }; '0x{0:X8} {1}' -f $x.HResult, $x.Message.Trim() }
function Mfw { foreach ($r in (New-Object -ComObject HNetCfg.FwPolicy2).Rules) { if ($r.Grouping -like '*- MFW' -or $r.Grouping -like 'Minimal Firewall*') { $r } } }
function Copies { @(Mfw | Where-Object { $_.Name -eq $Test }).Count }

Say "Windows $([Environment]::OSVersion.Version)"
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')
if (-not $admin) { Say 'STOP: open PowerShell with "Run as administrator" and run this again.'; return }
if (Get-Process MinimalFirewall -ErrorAction SilentlyContinue) { Say 'STOP: exit Minimal Firewall (tray icon, Exit) and run this again.'; return }

# 1. Write every rule back unchanged: shows which ones Windows refuses to update.
$all = @(Mfw); $bad = 0
foreach ($r in $all) { try { $r.Description = $r.Description } catch { $bad++; if ($bad -le 15) { Say "WRITE FAIL '$($r.Name)' dir=$($r.Direction) svc=$($r.serviceName): $(Err $_)" } } }
Say "1. MFW rules: $($all.Count), write failures: $bad"

# 2. Compare with the registry and with the rule store.
$key = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules'
$values = @((Get-Item $key).Property)
$stored = @(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object { $_.Group -like '*- MFW' -or $_.Group -like 'Minimal Firewall*' })
$missing = @($stored | Where-Object { $values -notcontains $_.Name })
Say "2. Store: $($stored.Count) MFW rules, not in registry: $($missing.Count), registry total: $($values.Count)"
$stored | Group-Object PolicyStoreSourceType, PrimaryStatus | ForEach-Object { Say "   $($_.Count) x $($_.Name)" }
Say "   policy keys: $(@('HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules','HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\Mdm\FirewallRules' | Where-Object { Test-Path $_ }).Count)"

# 3. Delete one orphaned rule, in the three ways available.
$rule = @(Mfw | Where-Object { $_.Name -eq $Test })
if ($rule.Count -eq 0) { Say "3. '$Test' is not there." }
elseif (Test-Path ([Environment]::ExpandEnvironmentVariables($rule[0].ApplicationName))) { Say "3. Skipped: the program of '$Test' exists." }
else {
  Say "3. '$Test': $($rule.Count) copies"
  try { (New-Object -ComObject HNetCfg.FwPolicy2).Rules.Remove($Test); Say '   a. remove by name: no error' } catch { Say "   a. remove by name: $(Err $_)" }
  Say "      left now: $(Copies)"; Start-Sleep 5; Say "      left after 5 s: $(Copies)"
  $rule = @(Mfw | Where-Object { $_.Name -eq $Test })
  if ($rule.Count) {
    try { $rule[0].Name = "$Test x"; Say '   b. rename: no error'; $rule[0].Name = $Test } catch { Say "   b. rename: $(Err $_)" }
    try { Get-NetFirewallRule -PolicyStore PersistentStore -DisplayName $Test -ErrorAction Stop | Remove-NetFirewallRule -ErrorAction Stop; Say '   c. remove by ID: no error' } catch { Say "   c. remove by ID: $(Err $_)" }
    Say "      left now: $(Copies)"
  }
}
$out | Set-Clipboard
Write-Host 'Copied to the clipboard.' -ForegroundColor Green
