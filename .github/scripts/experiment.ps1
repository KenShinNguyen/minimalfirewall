"OS $([Environment]::OSVersion.Version)"
function Show($l) { "$l :"; Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object { $_.DisplayName -like 'MFW*' } | ForEach-Object { $s=$_|Get-NetFirewallSecurityFilter; $p=$_|Get-NetFirewallPortFilter; $a=$_|Get-NetFirewallApplicationFilter; "   $($_.DisplayName) | $($_.Enabled) $($_.Direction) $($_.Action) $($_.Profile) | $($_.Group) | $($a.Program) $($p.Protocol) $($p.RemotePort -join '+') | user-limited: $($s.LocalUser -like 'D:(A;;CC;;;S-1-5-21-*')" } }
$a = "$PSScriptRoot\apply.ps1"
& $a -Undo; Show 'wide rule'
& $a; Show 'after apply'
& $a; Show 'apply twice'
& $a -Undo; Show 'after undo'
exit 0
