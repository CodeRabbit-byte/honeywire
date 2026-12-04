# root.ps1 - install or update the honeypot sensor on the Pi. This part
# needs root, so the Pi asks for its sudo password in this window. The
# password goes straight to the Pi over SSH and is never saved anywhere.
#   root.ps1             install or update (run after deploy-pi)
#   root.ps1 -Uninstall  remove the sensor, its user, key, pipe and firewall rules
param([switch]$Uninstall)
$cfg = Get-Content (Join-Path $PSScriptRoot 'pi.json') -Raw | ConvertFrom-Json
$arg = if ($Uninstall) { ' --uninstall' } else { '' }
& ssh -t -o ConnectTimeout=10 $cfg.host "sudo bash $($cfg.dir)/pi/install-root.sh$arg"
if ($LASTEXITCODE -ne 0) { Write-Host 'Root install failed (see above).'; exit 1 }
