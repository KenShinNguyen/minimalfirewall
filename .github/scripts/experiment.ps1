$global:ErrorActionPreference = 'Continue'; $ErrorActionPreference = 'Continue'
"OS $([Environment]::OSVersion.Version) PS $($PSVersionTable.PSVersion) user is service account: $([Security.Principal.WindowsIdentity]::GetCurrent().IsSystem)"
$svchost = "$env:SystemRoot\System32\svchost.exe"
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$url = 'http://www.msftconnecttest.com/connecttest.txt'
$t = "$env:TEMP\bits.txt"
function TryBits([string]$label) {
    Remove-Item $t -ErrorAction SilentlyContinue
    $since = Get-Date
    $job = Start-BitsTransfer -Source $url -Destination $t -Asynchronous -ErrorAction SilentlyContinue
    $state = 'none'
    for ($i = 0; $i -lt 12; $i++) { Start-Sleep 1; $state = (Get-BitsTransfer -JobId $job.JobId).JobState; if ($state -in 'Transferred','TransientError','Error') { break } }
    Get-BitsTransfer -JobId $job.JobId | Remove-BitsTransfer
    $n = @(Get-WinEvent -FilterHashtable @{LogName='Security';Id=5157;StartTime=$since} -ErrorAction SilentlyContinue | Where-Object { $_.Message -match 'svchost' }).Count
    "$label => BITS $state, svchost blocks: $n"
}
auditpol /set /subcategory:"{0CCE9226-69AE-11D9-BED3-505054503030}" /failure:enable | Out-Null
TryBits 'A default outbound allow'
# Keep the runner itself online: allow every running program except svchost.
Get-Process | Where-Object Path | Select-Object -ExpandProperty Path -Unique | Where-Object { $_ -notlike '*\svchost.exe' } | ForEach-Object { New-NetFirewallRule -DisplayName 'x-keep' -Group 'x-exp' -Direction Outbound -Action Allow -Program $_ -ErrorAction SilentlyContinue | Out-Null }
New-NetFirewallRule -DisplayName 'x-dns' -Group 'x-exp' -Direction Outbound -Action Allow -Program $svchost -Service Dnscache | Out-Null
# Existing outbound allow rules for svchost would hide the effect.
$old = @(Get-NetFirewallRule -Direction Outbound -Action Allow -Enabled True | Where-Object { $_.Group -ne 'x-exp' })
try {
    $old | Disable-NetFirewallRule
    Set-NetFirewallProfile -All -DefaultOutboundAction Block
    TryBits 'B block, no rule'
    New-NetFirewallRule -Name x-svc -DisplayName x-svc -Group 'x-exp' -Direction Outbound -Action Allow -Program $svchost -Service BITS -Protocol TCP -RemotePort 80,443 | Out-Null
    TryBits 'C service rule (BITS)'
    Remove-NetFirewallRule -Name x-svc
    New-NetFirewallRule -Name x-user -DisplayName x-user -Group 'x-exp' -Direction Outbound -Action Allow -Program $svchost -Protocol TCP -RemotePort 80,443 -LocalUser "D:(A;;CC;;;$sid)" -ErrorVariable e | Out-Null
    if ($e) { "create error: $e" }
    TryBits 'D user rule (my SID)'
    "stored LocalUser matches: $((Get-NetFirewallRule -Name x-user | Get-NetFirewallSecurityFilter).LocalUser -eq "D:(A;;CC;;;$sid)")"
    Remove-NetFirewallRule -Name x-user
    New-NetFirewallRule -Name x-user -DisplayName x-user -Group 'x-exp' -Direction Outbound -Action Allow -Program $svchost -Protocol TCP -RemotePort 80,443 -LocalUser 'D:(A;;CC;;;S-1-5-21-1-2-3-1001)' | Out-Null
    TryBits 'E user rule (other SID)'
    Remove-NetFirewallRule -Name x-user
    New-NetFirewallRule -Name x-all -DisplayName x-all -Group 'x-exp' -Direction Outbound -Action Allow -Program $svchost -Protocol TCP -RemotePort 80,443 | Out-Null
    TryBits 'F svchost without service'
} finally {
    Set-NetFirewallProfile -All -DefaultOutboundAction Allow
    $old | Enable-NetFirewallRule
    Remove-NetFirewallRule -Group 'x-exp'
}
'done'
exit 0
