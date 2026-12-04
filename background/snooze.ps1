# snooze.ps1 - pause LAN tripwire alerts while you scan your own network.
#   snooze.ps1              60 minutes
#   snooze.ps1 -Minutes 15  any length up to 1440 (24 hours)
#   snooze.ps1 -Off         end the snooze now
# Hits are still logged. Canary, health and Pi watch alerts are never
# snoozed. Discord gets a note when a snooze starts and when it ends.
param([int]$Minutes = 60, [switch]$Off)
$cfg = Get-Content (Join-Path $PSScriptRoot 'pi.json') -Raw | ConvertFrom-Json
$arg = if ($Off) { 'off' } else { "$Minutes" }
& ssh -o BatchMode=yes -o ConnectTimeout=10 $cfg.host "cd $($cfg.dir) && node tools/snooze.mjs $arg"
if ($LASTEXITCODE -ne 0) { Write-Host 'Snooze failed (see above).'; exit 1 }
