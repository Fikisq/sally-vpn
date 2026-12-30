param(
  [string]$WorkRoot = (Join-Path ([System.IO.Path]::GetTempPath()) 'sally-panel-build'),
  [string]$Source = 'https://github.com/MHSanaei/3x-ui.git',
  [string]$NpmCli = ''
)
$ErrorActionPreference = 'Stop'
function Invoke-BuildStep {
  param([string]$Exe, [string[]]$Arguments)
  & $Exe @Arguments
  if ($LASTEXITCODE -ne 0) { throw "$Exe failed ($LASTEXITCODE)" }
}
$revision = '522ad1e4b1da642e3acb3c22af0e920b585ca5ce'
$dir = Join-Path $WorkRoot ('.work\ui-' + [guid]::NewGuid().ToString('N'))
$env:TEMP = $env:TMP = Join-Path $WorkRoot '.tmp'
$env:npm_config_cache = Join-Path $WorkRoot '.cache\npm'
$output = Join-Path $WorkRoot 'mockups'
New-Item -ItemType Directory -Force -Path $env:TEMP,$output,(Split-Path $dir) | Out-Null
if ([int](node -p "process.versions.node.split('.')[0]") -lt 26) { throw 'Node.js 26 required' }
Invoke-BuildStep git @('-c','core.autocrlf=false','clone','--quiet','--depth','1','--branch','v3.13.0',$Source,$dir)
if ((git -C $dir rev-parse HEAD) -ne $revision) { throw 'Unexpected upstream version' }
Invoke-BuildStep git @('-C',$dir,'apply',"$PSScriptRoot\3x-ui.patch")
Copy-Item "$PSScriptRoot\sally.config.mjs" "$dir\frontend"
Copy-Item "$PSScriptRoot\SallyProfiles.tsx","$PSScriptRoot\sally.ts","$PSScriptRoot\sallyMock.ts" "$dir\frontend\src"
Push-Location "$dir\frontend"
try {
  $install = @('ci','--ignore-scripts','--no-audit','--no-fund')
  if ($NpmCli) { Invoke-BuildStep node (@($NpmCli) + $install) }
  else { Invoke-BuildStep npm.cmd $install }
  Invoke-BuildStep node @('node_modules/typescript/bin/tsc','--noEmit')
  Invoke-BuildStep node @('node_modules/vite/bin/vite.js','build','--config','sally.config.mjs')
  Copy-Item 'dist\3x-ui-sally.html' $output
  Write-Output "$output\3x-ui-sally.html"
} finally { Pop-Location }
