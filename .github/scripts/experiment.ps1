$ErrorActionPreference='Continue'
[Environment]::OSVersion.VersionString
$pol=New-Object -ComObject HNetCfg.FwPolicy2
function Seed($n){ 1..$n|%{ $r=New-Object -ComObject HNetCfg.FWRule;$r.Name="X - r$_";$r.Enabled=$true;$r.Grouping='Exp - MFW';$r.Protocol=256;$r.Action=1;$r.Direction=2;$r.ApplicationName="C:\gone\a$_.exe";$r.Profiles=0x7fffffff;$pol.Rules.Add($r)} }
function Live{ foreach($r in (New-Object -ComObject HNetCfg.FwPolicy2).Rules){ if($r.Grouping -eq 'Exp - MFW'){$r} } }
function Hr($e){ $x=$e.Exception; while($x.InnerException){$x=$x.InnerException}; '0x{0:X8}' -f $x.HResult }
$reader={ $end=(Get-Date).AddSeconds(20); while((Get-Date) -lt $end){ foreach($r in (New-Object -ComObject HNetCfg.FwPolicy2).Rules){ $null=$r.Name } } }
$other={ $end=(Get-Date).AddSeconds(20); $p=New-Object -ComObject HNetCfg.FwPolicy2; while((Get-Date) -lt $end){ $r=New-Object -ComObject HNetCfg.FWRule;$r.Name="Other $PID";$r.Grouping='Other';$r.Protocol=256;$r.Direction=2;$r.Action=1;$r.ApplicationName='C:\o.exe';try{$p.Rules.Add($r);$p.Rules.Remove("Other $PID")}catch{'writer '+$_.Exception.Message} } }
$same={ $end=(Get-Date).AddSeconds(20); while((Get-Date) -lt $end){ $a=@(foreach($r in (New-Object -ComObject HNetCfg.FwPolicy2).Rules){ if($r.Grouping -eq 'Exp - MFW'){$r} }); foreach($r in $a){ try{$r.Enabled=$true}catch{ 'writer '+$_.Exception.Message } } } }
foreach($case in @(@('other rules',$other),@('same rules',$same))){
  Seed 150; $jobs=1..3|%{ Start-Job $case[1] }; Start-Sleep 5
  $errs=@{}; $retry=0; $giveup=0
  foreach($r in @(Live)){ $n='D-'+[guid]::NewGuid().ToString('N')
    for($i=1;$i -le 10;$i++){ try{$r.Name=$n;break}catch{$k='rename '+(Hr $_);$errs[$k]++;$retry++; if($i -eq 10){$giveup++}; Start-Sleep -Milliseconds 50} }
    try{$pol.Rules.Remove($n)}catch{$k='remove '+(Hr $_);$errs[$k]++}
  }
  $left=@(Live).Count; $null=$jobs|Wait-Job; $w=@($jobs|Receive-Job -ErrorAction SilentlyContinue|Group-Object|%{"$($_.Count)x $($_.Name)"}); $jobs|Remove-Job
  "$($case[0]): errors=[$(($errs.GetEnumerator()|%{"$($_.Key)=$($_.Value)"}) -join ', ')] retries=$retry giveup=$giveup left=$left leftAfter=$(@(Live).Count) writer=[$($w -join '; ')]"
  while($l=@(Live)){ foreach($r in $l){ try{$pol.Rules.Remove($r.Name)}catch{} } }
}
exit 0
