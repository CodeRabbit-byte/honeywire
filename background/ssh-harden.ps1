# ssh-harden.ps1 - lock the Pi's real SSH to key logins, your user only,
# home network only. Root is never allowed to log in over SSH.
#   ssh-harden.ps1        apply (asks for the Pi's sudo password)
#   ssh-harden.ps1 -Undo  put SSH back to the Pi's own settings
#
# Lock-out safety:
#   1. it first checks this PC can log in with its key (no password);
#   2. after the change, a second connection from this PC must log in with
#      the key again. If that does not happen within 90 seconds, the Pi
#      rolls the change back by itself.
# Your open sessions stay open either way.
# The script runs from a root-only copy checked against this PC (verified-sudo.ps1).
param([switch]$Undo)
. (Join-Path $PSScriptRoot 'verified-sudo.ps1')
$cfg = Get-Content (Join-Path $PSScriptRoot 'pi.json') -Raw | ConvertFrom-Json
$script = "$($cfg.dir)/pi/ssh-harden.sh"

if ($Undo) {
  & ssh -t -o ConnectTimeout=10 $cfg.host (Get-VerifiedSudo $cfg.dir 'ssh-harden.sh' '--undo')
  exit $LASTEXITCODE
}

$keyOnly = @('-o', 'BatchMode=yes', '-o', 'PreferredAuthentications=publickey', '-o', 'PasswordAuthentication=no', '-o', 'ConnectTimeout=8')
& ssh @keyOnly $cfg.host "test -f $script"
if ($LASTEXITCODE -ne 0) {
  Write-Host 'This PC cannot log in to the Pi with its key (or deploy-pi.cmd has not copied ssh-harden.sh yet). Nothing changed.'
  exit 1
}
Write-Host 'Key login from this PC works. Applying; the Pi will ask for its sudo password.'

$nonce = [guid]::NewGuid().ToString('N')  # 32 hex characters
# Background proof: keeps trying a brand-new key-only login until the Pi
# says the new settings are live, then leaves the proof file for the Pi.
$job = Start-Job -ArgumentList $cfg.host, $nonce, $keyOnly -ScriptBlock {
  param($h, $n, $opts)
  $deadline = (Get-Date).AddMinutes(5)
  while ((Get-Date) -lt $deadline) {
    $out = & ssh @opts $h "if [ -f /run/ssh-harden-ready-$n ]; then touch /tmp/ssh-harden-ok-$n && echo proved; fi" 2>$null
    if ($out -match 'proved') { return 'proved' }
    Start-Sleep -Seconds 2
  }
  'gave up'
}
& ssh -t -o ConnectTimeout=10 $cfg.host (Get-VerifiedSudo $cfg.dir 'ssh-harden.sh' "--apply $nonce")
$code = $LASTEXITCODE
Stop-Job $job -ErrorAction SilentlyContinue
Remove-Job $job -Force -ErrorAction SilentlyContinue
if ($code -ne 0) { Write-Host 'Not applied (see above). SSH is unchanged.'; exit 1 }
Write-Host 'SSH is now key-only, home network only.'
