# abuseipdb.ps1 - set the AbuseIPDB API key the honeypot uses to report the
# internet trap's attackers once a day (free account: abuseipdb.com >
# Account > API > Create Key). The key is checked here, sent to the Pi on
# SSH stdin into ~/honeypot/data/abuseipdb.json (mode 600) and never
# printed, logged or saved on this laptop.
#   abuseipdb.ps1        set it
#   abuseipdb.ps1 -Off   remove it (reporting stops)
param([switch]$Off)
$ErrorActionPreference = 'Stop'
$cfg = Get-Content (Join-Path $PSScriptRoot 'pi.json') -Raw | ConvertFrom-Json
$ssh = @('-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10')
if ($Off) { & ssh @ssh $cfg.host "rm -f $($cfg.dir)/data/abuseipdb.json"; Write-Host 'Key removed.'; exit 0 }
$sec = Read-Host 'Paste the AbuseIPDB API key (input hidden)' -AsSecureString
$key = ([System.Net.NetworkCredential]::new('', $sec).Password).Trim()
if ($key -notmatch '^[A-Za-z0-9]{20,200}$') { Write-Host 'That does not look like an AbuseIPDB key. Nothing saved.'; exit 1 }
$json = (@{ key = $key } | ConvertTo-Json -Compress)
$json | & ssh @ssh $cfg.host "mkdir -p $($cfg.dir)/data && cd $($cfg.dir)/data && umask 077 && cat > abuseipdb.json"
$key = $null; $json = $null
if ($LASTEXITCODE -ne 0) { Write-Host 'Could not reach the Pi. Nothing saved.'; exit 1 }
Write-Host 'Saved on the Pi. The next daily digest reports the previous day.'
