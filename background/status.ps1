# status.ps1 - is the honeypot running, and what has it seen today?
$cfg = Get-Content (Join-Path $PSScriptRoot 'pi.json') -Raw | ConvertFrom-Json
& ssh -o BatchMode=yes -o ConnectTimeout=10 $cfg.host "echo sensor: `$(systemctl is-active honeypot-sensor.service), collector: `$(systemctl --user is-active honeypot-collector.service), watch: `$(systemctl is-active honeypot-watch.service 2>/dev/null | grep -qx active && echo active-root || systemctl --user is-active honeypot-watch.service);systemctl show -p MemoryCurrent honeypot-sensor.service; cd $($cfg.dir) && node tools/status.mjs"
