# discord.ps1 - set the Discord webhook the honeypot posts to (LAN tripwire
# alerts and the daily digest). Paste the channel's webhook link (Edit
# Channel > Integrations > Webhooks > Copy Webhook URL). It is checked here
# (discord.com webhook URLs only), sent to the Pi on SSH stdin into
# ~/honeypot/data/discord.json (mode 600) and never printed, logged or
# saved on this laptop. The collector picks it up without a restart.
#   discord.ps1        set it
#   discord.ps1 -Off   remove it
param([switch]$Off)
$ErrorActionPreference = 'Stop'
$cfg = Get-Content (Join-Path $PSScriptRoot 'pi.json') -Raw | ConvertFrom-Json
$ssh = @('-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10')
$ok = '^https://discord\.com/api/webhooks/\d{5,25}/[\w-]{20,200}$'
if ($Off) { & ssh @ssh $cfg.host "rm -f $($cfg.dir)/data/discord.json"; Write-Host 'Webhook removed.'; exit 0 }
$sec = Read-Host 'Paste the webhook URL (input hidden)' -AsSecureString
$url = ([System.Net.NetworkCredential]::new('', $sec).Password).Trim()
if ($url -notmatch $ok) { Write-Host 'That is not a discord.com webhook URL (https://discord.com/api/webhooks/...). Nothing saved.'; exit 1 }
$json = (@{ webhook = $url } | ConvertTo-Json -Compress)
$json | & ssh @ssh $cfg.host "mkdir -p $($cfg.dir)/data && cd $($cfg.dir)/data && umask 077 && cat > discord.json"
$url = $null; $json = $null
if ($LASTEXITCODE -ne 0) { Write-Host 'Could not reach the Pi. Nothing saved.'; exit 1 }
Write-Host 'Saved on the Pi.'
