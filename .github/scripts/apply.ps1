# Replaces the wide test rule "svchost may use the web" with one that only covers your own
# Windows account. Run in PowerShell as Administrator. To go back: add  -Undo
param([switch]$Undo)
$ErrorActionPreference = 'Stop'
$wide = 'MFW - TEST svchost web - Out - TCP'
$narrow = 'MFW - svchost web (my account) - Out - TCP'
$common = @{
    Group = 'Minimal Firewall - MFW'; Direction = 'Outbound'; Action = 'Allow'; Profile = 'Any'
    Program = '%SystemRoot%\System32\svchost.exe'; Protocol = 'TCP'; RemotePort = '80', '443'
}
function Find([string]$name) { @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -eq $name }) }

if ($Undo) {
    if (@(Find $wide).Count -eq 0) { New-NetFirewallRule -DisplayName $wide @common | Out-Null }
    Find $narrow | Remove-NetFirewallRule
    Write-Host 'Undone: the wide test rule is back.'
    return
}

# The signed-in account, even when this window runs as a different administrator.
$sid = $null
$shell = Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" | Select-Object -First 1
if ($shell) { $sid = (Invoke-CimMethod -InputObject $shell -MethodName GetOwnerSid).Sid }
if (-not $sid) { $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
if ($sid -notmatch '^S-1-(5-21|12-1)-') { throw 'Could not find the signed-in account. Nothing was changed.' }
$scope = "D:(A;;CC;;;$sid)"

Find $narrow | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName $narrow @common -LocalUser $scope | Out-Null
$made = @(Find $narrow)
if ($made.Count -ne 1 -or ($made[0] | Get-NetFirewallSecurityFilter).LocalUser -ne $scope) {
    $made | Remove-NetFirewallRule
    throw 'The limited rule could not be verified and was removed. The test rule was kept.'
}
Find $wide | Remove-NetFirewallRule
Write-Host 'Done: svchost may use the web only for your account. The wide test rule was removed.'
Write-Host 'Now quit OneDrive, start it again and check that it syncs (Lockdown on).'
