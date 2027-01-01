"OS $([Environment]::OSVersion.Version)"
function Show($l) {
    "== $l"
    foreach ($r in Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object { $_.DisplayName -like 'MFW*' }) {
        $limited = ($r | Get-NetFirewallSecurityFilter).LocalUser -match 'S-1-5-21-'
        $p = $r | Get-NetFirewallPortFilter
        $a = $r | Get-NetFirewallApplicationFilter
        $ports = $p.RemotePort -join '+'
        "   $($r.DisplayName) | $($r.Enabled) $($r.Direction) $($r.Action) $($r.Profile) | $($r.Group) | $($a.Program) $($p.Protocol) $ports | limited=$limited"
    }
}
$a = "$PSScriptRoot\apply.ps1"
& $a -Undo; Show 'wide rule'
& $a; Show 'after apply'
& $a; Show 'apply twice'
& $a -Undo; Show 'after undo'
exit 0
