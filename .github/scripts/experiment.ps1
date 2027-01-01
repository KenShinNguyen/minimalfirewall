$ErrorActionPreference='Continue'
[Environment]::OSVersion.VersionString
$pol = New-Object -ComObject HNetCfg.FwPolicy2
$G='Experiment - MFW'
function Add($name,$app,$svc,$proto,$dir,$remote='*',$desc=''){
  $r=New-Object -ComObject HNetCfg.FWRule
  $r.Name=$name;$r.Description=$desc;$r.Enabled=$true;$r.Grouping=$G;$r.Protocol=$proto;$r.Action=1;$r.Direction=$dir
  if($svc){$r.serviceName=$svc}
  if($app){$r.ApplicationName=$app}
  if($proto -in 6,17){$r.LocalPorts='*';$r.RemotePorts='*'}
  $r.LocalAddresses='*';$r.RemoteAddresses=$remote;$r.Profiles=0x7fffffff;$r.InterfaceTypes='All'
  try{$pol.Rules.Add($r)}catch{"ADD FAIL $name : $($_.Exception.Message)"}
}
function Live{ @($pol.Rules | Where-Object { $_.Grouping -eq $G }) }
function Clean{ foreach($r in Live){ $n='zz'+[guid]::NewGuid().ToString('N'); try{$r.Name=$n;$pol.Rules.Remove($n)}catch{"CLEAN FAIL $($r.Name): $($_.Exception.Message)"; try{$pol.Rules.Remove($r.Name)}catch{}} } }
function Wipe($label,$rules){
  $bad=0
  foreach($r in $rules){ $o=$r.Name;$n='MFW-Delete-'+[guid]::NewGuid().ToString('N')
    try{$r.Name=$n}catch{$bad++; '{0}: RENAME FAIL {1} svc={2} app={3} 0x{4:X8} {5}' -f $label,$o,$r.serviceName,$r.ApplicationName,$_.Exception.HResult,$_.Exception.Message; continue}
    try{$pol.Rules.Remove($n)}catch{$bad++; '{0}: REMOVE FAIL {1} 0x{2:X8} {3}' -f $label,$o,$_.Exception.HResult,$_.Exception.Message}
  }
  "$label : $(@($rules).Count) rules, $bad failures, left $((Live).Count)"
}
$sh='C:\Windows\System32\svchost.exe'
# 1 services, user services, unknown services
foreach($s in 'DoSvc','BITS','NlaSvc','Dnscache','wlidsvc','WpnUserService_8516630','CDPUserSvc_7bacba6','NoSuchService'){ Add "X - $s - UDP" $sh $s 17 2; Add "X - $s - TCP" $sh $s 6 2; Add "X - $s - In" $sh $s 6 1 }
Wipe 'services' (Live); Clean
# 2 programs, missing programs, same names, WindowsApps
1..30|%{ Add "X - p$_" "C:\Windows\System32\prog$_.exe" '' 256 2 }
Add 'X - same' 'C:\a\a.exe' '' 256 2; Add 'X - same' 'C:\a\a.exe' '' 256 1; Add 'X - same' 'C:\a\b.exe' '' 256 2
Add 'X - store' 'C:\Program Files\WindowsApps\Foo_1.0_x64__abc\app\foo.exe' '' 256 2
Wipe 'programs' (Live); Clean
# 3 exact duplicates
1..3|%{ Add 'X - dup' 'C:\a\a.exe' '' 256 2 }
"dups live: $((Live).Count)"; Wipe 'duplicates' (Live); Clean
# 4 differ only by name / description
Add 'X - n1' 'C:\a\a.exe' '' 256 2; Add 'X - n2' 'C:\a\a.exe' '' 256 2; Add 'X - n2' 'C:\a\a.exe' '' 256 2 '*' 'd'
Wipe 'differ by name' (Live); Clean
# 5 staged replacement: old any, new LocalSubnet with same name; delete old
1..40|%{ Add "X - r$_" "C:\Windows\System32\prog$_.exe" '' 256 2 }
$old=Live
1..40|%{ Add "X - r$_" "C:\Windows\System32\prog$_.exe" '' 256 2 'LocalSubnet' }
# app style: rename all, then remove all
$map=@{}; $f=0
foreach($r in $old){ $o=$r.Name;$n='MFW-Delete-'+[guid]::NewGuid().ToString('N'); try{$r.Name=$n}catch{$f++; "staged RENAME FAIL $o $($_.Exception.Message)"}; $map[$n]=$r }
foreach($n in $map.Keys){ try{$pol.Rules.Remove($n)}catch{$f++; "staged REMOVE FAIL $($_.Exception.Message)"} }
"staged: $f failures, left $((Live).Count)"; Clean
# 6 stale COM objects: rule modified or deleted by another caller before the rename
Add 'X - stale' 'C:\a\a.exe' '' 256 2
$a=@(Live)[0]; $pol2=New-Object -ComObject HNetCfg.FwPolicy2
$b=@($pol2.Rules|?{$_.Name -eq 'X - stale'})[0]; $b.Description='changed elsewhere'
try{$a.Name='X - stale2';"stale-modified rename ok: $((Live)|%{$_.Name+'/'+$_.Description})"}catch{"stale-modified: 0x{0:X8} {1}" -f $_.Exception.HResult,$_.Exception.Message}
$pol2.Rules.Remove(@(Live)[0].Name)
try{$a.Name='X - gone';"deleted rename ok, left $((Live).Count)"}catch{"deleted rename: 0x{0:X8} {1}" -f $_.Exception.HResult,$_.Exception.Message}
try{$pol.Rules.Remove('X - not there');'remove missing: ok'}catch{"remove missing: 0x{0:X8} {1}" -f $_.Exception.HResult,$_.Exception.Message}
Clean
# 7 re-add a removed live object, and re-add a live one
Add 'X - re' 'C:\a\a.exe' '' 256 2; $a=@(Live)[0]; 
try{$pol.Rules.Add($a);"add live again ok: $((Live).Count)"}catch{"add live again: 0x{0:X8} {1}" -f $_.Exception.HResult,$_.Exception.Message}
$pol.Rules.Remove('X - re')
try{$pol.Rules.Add($a);"add removed ok: $((Live).Count)"}catch{"add removed: 0x{0:X8} {1}" -f $_.Exception.HResult,$_.Exception.Message}
$b=@(Live)[0]; try{$a.Name='X - renamed via old';"old object rename ok: $((Live)|%{$_.Name})"}catch{"old object rename: 0x{0:X8} {1}" -f $_.Exception.HResult,$_.Exception.Message}
Clean
# 8 stress
$f=0; 1..300|%{ Add "X - s$_" "C:\Windows\System32\prog$_.exe" '' 256 2 }
Wipe 'stress' (Live); Clean
"end left $((Live).Count)"
exit 0
