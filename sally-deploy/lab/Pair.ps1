# Run on Windows after restoring Clean-SSH snapshots.
param(
    [string]$LabDir = ''
)
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot
if(-not $LabDir){
    if(Test-Path -LiteralPath (Join-Path $root '.work\ssh_config')){
        $LabDir=$root
    } elseif($env:SALLY_LAB_DIR -and (Test-Path -LiteralPath (Join-Path $env:SALLY_LAB_DIR '.work\ssh_config'))){
        $LabDir=$env:SALLY_LAB_DIR
    } else {
        throw 'Lab .work\ssh_config not found. Pass -LabDir or set SALLY_LAB_DIR.'
    }
}
$env:TMP=$env:TEMP=Join-Path $LabDir '.tmp'
New-Item -ItemType Directory -Force -Path $env:TEMP | Out-Null
$config=Join-Path $LabDir '.work\ssh_config'
$known=Join-Path $LabDir '.work\keys\known_hosts'
$names=@('master','germany','netherlands','finland')
for($i=0;$i -lt 4;$i++){
    $aliasName='sally-'+$names[$i]
    $ip="192.168.128.$(10+$i)"
    $resolved=& ssh.exe -T -F $config -G $aliasName
    if($resolved -notcontains "hostname $ip"){throw "Unexpected address: $aliasName"}
    $check=& ssh.exe -T -o ConnectionAttempts=12 -F $config $aliasName 'hostname; systemd-detect-virt'
    if($LASTEXITCODE -ne 0 -or $check[0] -ne $aliasName -or $check[1] -ne 'vmware'){throw "Unexpected guest: $aliasName"}
}
$pub=& ssh.exe -T -F $config sally-master 'set -e; umask 077; mkdir -p /root/.ssh; if test ! -f /root/.ssh/sally_lab; then ssh-keygen -q -t ed25519 -N '''' -C sally-lab-controller -f /root/.ssh/sally_lab; fi; cat /root/.ssh/sally_lab.pub'
if($LASTEXITCODE -ne 0 -or $pub -notmatch '^ssh-ed25519 [A-Za-z0-9+/=]+ sally-lab-controller$'){throw 'Lab key generation failed'}
& scp.exe -F $config $known sally-master:/root/.ssh/sally_lab_hosts
if($LASTEXITCODE -ne 0){throw 'Host key copy failed'}
foreach($node in $names[1..3]){
    $line='from="192.168.128.10",restrict '+$pub
    $line | ssh.exe -T -F $config "sally-$node" 'set -eu; umask 077; f=/root/.ssh/authorized_keys; t=$(mktemp); tr -d ''\r'' > $t; if ! grep -Fxq -f $t $f; then cat $t >> $f; fi; unlink $t'
    if($LASTEXITCODE -ne 0){throw "Pairing failed: $node"}
    Write-Output "Paired sally-$node"
}
