# Windows -> lab controller VM (sally-master). Does not start services.
param(
    [string]$BotProject = '',
    [string]$LabDir = '',
    [string]$SallyBinary = ''
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
if (-not $LabDir) {
    if (Test-Path -LiteralPath (Join-Path $root '.work\ssh_config')) {
        $LabDir = $root
    } elseif ($env:SALLY_LAB_DIR -and (Test-Path -LiteralPath (Join-Path $env:SALLY_LAB_DIR '.work\ssh_config'))) {
        $LabDir = $env:SALLY_LAB_DIR
    } else {
        throw 'Lab .work\ssh_config not found. Pass -LabDir or set SALLY_LAB_DIR.'
    }
}
if (-not $BotProject) {
    $parent = Split-Path $root
    if (Test-Path -LiteralPath (Join-Path $parent 'compose.yaml')) {
        $BotProject = $parent
    }
}
if (-not $SallyBinary -and $env:SALLY_BINARY -and (Test-Path -LiteralPath $env:SALLY_BINARY)) {
    $SallyBinary = $env:SALLY_BINARY
}
$env:TMP = $env:TEMP = Join-Path $LabDir '.tmp'
New-Item -ItemType Directory -Force -Path $env:TEMP, (Join-Path $LabDir '.cache') | Out-Null
$config = Join-Path $LabDir '.work\ssh_config'
$resolved = & ssh.exe -T -F $config -G sally-master
if ($resolved -notcontains 'hostname 192.168.128.10') { throw 'Not the lab controller' }
$check = & ssh.exe -T -F $config sally-master 'hostname; systemd-detect-virt'
if ($LASTEXITCODE -ne 0 -or $check[0] -ne 'sally-master' -or $check[1] -ne 'vmware') { throw 'Unexpected VM' }

& ssh.exe -T -F $config sally-master 'install -d -m 700 /opt/sally-deploy /opt/sally-deploy/assets /opt/sally-deploy/tests /var/cache/sally-deploy'
if ($LASTEXITCODE -ne 0) { throw 'Directory creation failed' }

function Copy-SallyLabFiles([string[]]$Paths, [string]$Destination) {
    & scp.exe -F $config @Paths "sally-master:$Destination"
    if ($LASTEXITCODE -ne 0) { throw "SCP failed: $Destination" }
}

Copy-SallyLabFiles @(
    "$root\sally.py",
    "$root\model.py",
    "$root\templates.py",
    "$root\deploy.py",
    "$root\guest.py",
    "$PSScriptRoot\plan.json"
) '/opt/sally-deploy/'
Copy-SallyLabFiles @("$root\assets\profile.json") '/opt/sally-deploy/assets/'
Copy-SallyLabFiles @("$root\tests\lab_smoke.py") '/opt/sally-deploy/tests/'

$archive = Join-Path $LabDir '.cache\panel.tgz'
if (Test-Path -LiteralPath $archive) {
    if ((Get-FileHash $archive).Hash.ToLower() -ne '7aa3b6126dc28e72605965e239cdb18fff87d065f555ac634694713b74ce3086') {
        throw 'Invalid stock 3x-ui 3.13.0 archive'
    }
    Copy-SallyLabFiles @($archive) '/var/cache/sally-deploy/panel.tgz'
}
if ($SallyBinary -and (Test-Path -LiteralPath $SallyBinary)) {
    Copy-SallyLabFiles @($SallyBinary) '/var/cache/sally-deploy/x-ui-sally'
}
if ($BotProject) {
    $files = @(
        'compose.yaml', 'pyproject.toml', 'uv.lock', 'deploy/Dockerfile', 'alembic.ini', '.dockerignore',
        'deploy/diag/Dockerfile', 'deploy/diag/worker.py', 'deploy/diag/sally-export-outbounds.py',
        'deploy/diag/sally-export-outbounds.path', 'deploy/diag/sally-export-outbounds.service'
    )
    foreach ($d in @('src/vps_bot', 'migrations', 'migrations/versions')) {
        foreach ($file in Get-ChildItem -LiteralPath (Join-Path $BotProject $d) -File -Filter '*.py') {
            $files += "$d/$($file.Name)"
        }
    }
    $bundle = Join-Path $LabDir '.cache\bot.tgz'
    & tar.exe -czf $bundle -C $BotProject @files
    if ($LASTEXITCODE -ne 0) { throw 'Bot packaging failed' }
    Copy-SallyLabFiles @($bundle) '/var/cache/sally-deploy/bot.tgz'
}
Write-Output 'Sally Deploy v2 published to sally-master:/opt/sally-deploy'
