# deploy-pi.ps1 - copy the honeypot's code to the Raspberry Pi (pi.json),
# run its tests there and (re)start its collector user unit. Copies code
# only, never data/, and touches no other project's files or services.
# The sensor itself needs sudo: run root.cmd after the first deploy and
# after any change under sensor/ or lib/.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$cfg = Get-Content (Join-Path $PSScriptRoot 'pi.json') -Raw | ConvertFrom-Json
$ssh = @('-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10')
$tgz = Join-Path ([IO.Path]::GetTempPath()) 'honeypot-deploy.tgz'
Push-Location $root
# Windows' own bsdtar (GNU tar from Git would read C: as a remote host)
$tar = Join-Path $env:SystemRoot 'System32\tar.exe'
try { & $tar -czf $tgz sensor lib collector watch tools pi test README.md package.json } finally { Pop-Location }
if ($LASTEXITCODE -ne 0) { Write-Host 'Could not pack the code.'; exit 1 }
& scp @ssh $tgz "$($cfg.host):honeypot-deploy.tgz"
if ($LASTEXITCODE -ne 0) { Remove-Item $tgz; Write-Host 'Could not copy to the Pi.'; exit 1 }
& ssh @ssh $cfg.host "mkdir -p $($cfg.dir) && rm -rf $($cfg.dir)/sensor $($cfg.dir)/lib $($cfg.dir)/collector $($cfg.dir)/watch $($cfg.dir)/tools $($cfg.dir)/test $($cfg.dir)/pi && tar -xzf honeypot-deploy.tgz -C $($cfg.dir) && rm honeypot-deploy.tgz && bash $($cfg.dir)/pi/install.sh"
$code = $LASTEXITCODE
Remove-Item $tgz
if ($code -ne 0) { Write-Host 'Deploy failed.'; exit 1 }
Write-Host 'Deployed.'
