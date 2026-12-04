# root.ps1 - install or update the parts that need root: the sensor, the
# Pi watch (runs as root), the private extra ports and the firewall rules.
# The Pi asks for its sudo password in this window; the password goes
# straight to the Pi over SSH and is never saved anywhere. The code is
# checked against this PC's copy before it runs as root (verified-sudo.ps1).
#   root.ps1             install or update (run after deploy-pi)
#   root.ps1 -NewPorts   same, and pick new private extra tripwire ports
#   root.ps1 -Uninstall  remove the sensor, the root Pi watch, its settings,
#                        the key, pipe and firewall rules
param([switch]$Uninstall, [switch]$NewPorts)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'verified-sudo.ps1')
$cfg = Get-Content (Join-Path $PSScriptRoot 'pi.json') -Raw | ConvertFrom-Json
$arg = if ($Uninstall) { '--uninstall' } elseif ($NewPorts) { '--new-ports' } else { '' }
& ssh -t -o ConnectTimeout=10 $cfg.host (Get-VerifiedSudo $cfg.dir 'install-root.sh' $arg)
if ($LASTEXITCODE -ne 0) { Write-Host 'Root install failed or was refused (see above).'; exit 1 }
