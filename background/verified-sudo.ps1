# verified-sudo.ps1 - dot-sourced by root.ps1 and ssh-harden.ps1.
#
# Code on the Pi lives in the normal user's folder. Anyone who got that
# user's shell could change it and wait for you to run it with sudo. So the
# root scripts are never run from there. Instead, as root, the Pi copies the
# code into a root-only folder, checks that the copy is byte for byte what
# this PC has, and only then runs it from that folder.

# Same files as deploy-pi copies, minus tests and docs.
$script:CodeDirs = @('sensor', 'lib', 'watch', 'tools', 'pi', 'package.json')

# SHA-256 over "<sha256>  <path>\n" lines in byte order of path: exactly what
#   find ... -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum
# prints on the Pi.
function Get-CodeHash([string]$Root) {
  $lines = foreach ($d in $script:CodeDirs) {
    $p = Join-Path $Root $d
    $files = if (Test-Path $p -PathType Leaf) { @(Get-Item $p) } else { Get-ChildItem $p -Recurse -File }
    foreach ($f in $files) {
      $rel = $f.FullName.Substring($Root.Length + 1).Replace('\', '/')
      [pscustomobject]@{ rel = $rel; line = "$((Get-FileHash $f.FullName -Algorithm SHA256).Hash.ToLower())  $rel`n" }
    }
  }
  $sorted = [System.Collections.Generic.List[object]]::new($lines)
  $sorted.Sort([Comparison[object]] { param($a, $b) [string]::CompareOrdinal($a.rel, $b.rel) })
  $bytes = [Text.Encoding]::UTF8.GetBytes((($sorted | ForEach-Object { $_.line }) -join ''))
  $sha = [Security.Cryptography.SHA256]::Create()
  ($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') }) -join ''
}

# The command to run over `ssh -t`: copy, check, then run pi/<script> as root
# from the checked copy. $Dir is the project folder relative to the Pi
# user's home; $Args are passed to the script.
function Get-VerifiedSudo([string]$Dir, [string]$Script, [string]$ScriptArgs) {
  if ($Dir -notmatch '^[A-Za-z0-9._-]+$') { throw "pi.json dir must be a plain folder name" }
  if ($ScriptArgs -notmatch '^[A-Za-z0-9 -]*$') { throw "unexpected arguments" }
  $hash = Get-CodeHash (Split-Path -Parent $PSScriptRoot)
  $list = $script:CodeDirs -join ' '
  # One line, so bash has read all of it before anything runs (stdin then
  # goes to /dev/null). Nothing from outside is put in except values checked
  # above. Sent base64-encoded: Windows PowerShell mangles quotes in
  # arguments to ssh, and base64 has none.
  $inner = 'exec </dev/null; set -e; O="$SUDO_USER"; H="$(getent passwd "$O" | cut -d: -f6)"; P="$H/' + $Dir + '"; ' +
    'S=/root/honeypot-stage; rm -rf "$S"; mkdir -m 700 "$S"; cd "$P"; cp -r ' + $list + ' "$S/"; cd "$S"; ' +
    'if [ -n "$(find ' + $list + ' ! -type f ! -type d)" ]; then echo "REFUSED: links or special files in the code on the Pi"; exit 3; fi; ' +
    'h="$(find ' + $list + ' -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -c1-64)"; ' +
    'if [ "$h" != "' + $hash + '" ]; then echo "REFUSED: the code on the Pi is not the code on this PC. Run deploy-pi.cmd first; if you just did, someone changed it."; exit 3; fi; ' +
    'echo "== code on the Pi matches this PC"; ' +
    'HONEYPOT_OWNER="$O" HONEYPOT_PROJECT="$P" bash "$S/pi/' + $Script + '" ' + $ScriptArgs
  $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($inner + "`n"))
  "echo $b64 | base64 -d | sudo bash"
}
