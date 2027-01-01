[Environment]::OSVersion.VersionString
function Seed($n){1..$n|%{ $r=New-Object -ComObject HNetCfg.FWRule;$r.Name='MFW - RazerCortex';$r.Description='N/A';$r.Enabled=$true;$r.Grouping='Minimal Firewall - MFW';$r.Protocol=256;$r.Action=1;$r.Direction=2;$r.ApplicationName="C:\gone\a$_.exe";$r.Profiles=0x7fffffff;(New-Object -ComObject HNetCfg.FwPolicy2).Rules.Add($r)}}
Seed 1; ./.github/scripts/diag.ps1
'-----'; Seed 3; ./.github/scripts/diag.ps1
'-----'; ./.github/scripts/diag.ps1
exit 0
