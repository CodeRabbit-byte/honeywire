# test-alert.ps1 - check every alert path for real: posts a test message to
# Discord, sends one fake login to the Pi's own tripwire (127.0.0.1:21) and
# checks it came through the sensor, the one-way pipe and the collector, and
# reports when the sensor and the Pi watch last checked in. Takes up to a
# minute. You should then see two Discord messages: the test, and a LAN
# tripwire alert from 127.0.0.1.
$cfg = Get-Content (Join-Path $PSScriptRoot 'pi.json') -Raw | ConvertFrom-Json
& ssh -o BatchMode=yes -o ConnectTimeout=10 $cfg.host "echo sensor: `$(systemctl is-active honeypot-sensor.service), collector: `$(systemctl --user is-active honeypot-collector.service), watch: `$(systemctl is-active honeypot-watch.service 2>/dev/null | grep -qx active && echo active-root || systemctl --user is-active honeypot-watch.service); cd $($cfg.dir) && node tools/check-alerts.mjs"
if ($LASTEXITCODE -ne 0) { Write-Host 'Some checks failed (see above).'; exit 1 }
