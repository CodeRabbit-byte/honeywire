# canary.ps1 - plant a canary: a text file that looks like a saved router
# login, with a password that exists nowhere else. The address in it is the
# Pi's fake web admin page and fake FTP. Anyone who reads the file and tries
# the login sets off a "CANARY TRIPPED" alert on Discord, at once, even if
# that address is on the LAN ignore list.
#   canary.ps1 -Path D:\x\notes.txt plant one there (any number of canaries)
# There is no default location: pick your own, so nobody can learn it from
# this code. Without -Path it asks for one.
param([Parameter(Mandatory = $true)][string]$Path)
$ErrorActionPreference = 'Stop'
$cfg = Get-Content (Join-Path $PSScriptRoot 'pi.json') -Raw | ConvertFrom-Json
$ssh = @('-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10')
if (Test-Path $Path) { Write-Host "$Path already exists. Nothing changed."; exit 1 }
# Works in Windows PowerShell 5.1 too (RandomNumberGenerator.GetInt32 does not exist there).
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
function Get-SecureInt([int]$Min, [int]$Max) { $b = New-Object byte[] 4; $rng.GetBytes($b); $Min + [int]([BitConverter]::ToUInt32($b, 0) % [uint32]($Max - $Min)) }
# A plain random password, like the one printed on a router's sticker, so its
# shape gives nothing away. 10-14 characters, no look-alikes (0/O, 1/l/I).
$chars = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
$pw = -join (1..(Get-SecureInt 10 15) | ForEach-Object { $chars[(Get-SecureInt 0 $chars.Length)] })
$pi = ($cfg.host -split '@')[-1]
$text = @"
Home network - router admin (backup copy)

Admin page:  http://${pi}:8080
Username:    admin
Password:    $pw

FTP backups: ftp://${pi}  (same login)
"@
# Tell the Pi first, so the canary is armed before the file exists.
$pw | & ssh @ssh $cfg.host "cd $($cfg.dir) && node tools/add-canary.mjs"
if ($LASTEXITCODE -ne 0) { Write-Host 'Could not reach the Pi. Nothing planted.'; exit 1 }
Set-Content -Path $Path -Value $text -Encoding UTF8
$pw = $null
Write-Host "Canary planted: $Path"
Write-Host 'It is armed on the Pi. Do not use that login yourself (it will alert).'
