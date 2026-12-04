#!/usr/bin/env bash
# Locks the Pi's real SSH down to key logins from the home network. Run with
# sudo from background\ssh-harden.cmd, which also proves a key login still
# works afterwards; if no proof arrives within 90 seconds the change is
# rolled back by itself, so a mistake cannot lock you out.
#
#   sudo bash ssh-harden.sh --apply NONCE   apply, then wait for the proof
#   sudo bash ssh-harden.sh --undo          remove the change
#
# It adds one file, /etc/ssh/sshd_config.d/10-honeypot-hardening.conf.
# sshd uses the first value it reads for a setting, and this file sorts
# before 50-cloud-init.conf and the main sshd_config, so it wins.
# Open SSH sessions are not closed: sshd is reloaded, not restarted.
set -euo pipefail

CONF=/etc/ssh/sshd_config.d/10-honeypot-hardening.conf
SRC="$(cd "$(dirname "$0")/.." && pwd)"
# Set by root.cmd/ssh-harden.cmd, which run this from a checked root-only copy.
OWNER="${HONEYPOT_OWNER:-$(stat -c %U "$SRC")}"
# The home network range (for example 10.0.0.0/24), from the Pi's own
# address; set LAN_CIDR=... to override.
LAN_CIDR="${LAN_CIDR:-$(bash "$SRC/pi/lan-cidr.sh")}" || { echo "could not work out the home network range; run with LAN_CIDR=192.168.x.0/24"; exit 1; }

[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 1; }
[ "$OWNER" != root ] || { echo "the project folder must belong to the normal user"; exit 1; }
[[ "$OWNER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || { echo "unexpected user name: $OWNER"; exit 1; }

reload() {
  sshd -t
  if systemctl is-active --quiet ssh.service; then systemctl reload ssh.service
  else echo "   (ssh.service is not running as a daemon; the change applies to the next connection)"; fi
}

undo() {
  rm -f "$CONF"
  reload
}

if [ "${1:-}" = "--undo" ]; then
  undo
  echo "Removed. SSH is back to the Pi's own settings (passwords allowed again)."
  exit 0
fi

[ "${1:-}" = "--apply" ] && [[ "${2:-}" =~ ^[0-9a-f]{16,64}$ ]] || { echo "usage: ssh-harden.sh --apply NONCE | --undo"; exit 1; }
NONCE="$2"
READY="/run/ssh-harden-ready-$NONCE"
OK="/tmp/ssh-harden-ok-$NONCE"

KEYS="$(getent passwd "$OWNER" | cut -d: -f6)/.ssh/authorized_keys"
if ! grep -qE '^(ssh-(ed25519|rsa)|ecdsa-sha2-|sk-)' "$KEYS" 2>/dev/null; then
  echo "No SSH key in $KEYS: refusing, this would lock you out."
  exit 1
fi

echo "== writing $CONF"
cat > "$CONF.new" <<EOF
# Added by honeypot/pi/ssh-harden.sh (undo: background\\ssh-harden.cmd -Undo).
# Key logins only, only for $OWNER, only from the home network.
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AuthenticationMethods publickey
AllowUsers $OWNER@$LAN_CIDR $OWNER@127.0.0.1 $OWNER@::1 $OWNER@fe80::/10
MaxAuthTries 3
LoginGraceTime 30
EOF
chmod 0644 "$CONF.new"
mv "$CONF.new" "$CONF"
if ! sshd -t; then
  rm -f "$CONF"
  echo "sshd rejected the settings; nothing changed."
  exit 1
fi
reload
echo "== applied; waiting up to 90 s for a fresh key login to prove it works..."
touch "$READY"
for _ in $(seq 1 90); do
  if [ -f "$OK" ] && [ "$(stat -c %U "$OK")" = "$OWNER" ]; then
    rm -f "$READY" "$OK"
    echo "== key login confirmed with the new settings"
    sshd -T 2>/dev/null | grep -E '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin|authenticationmethods|allowusers|maxauthtries) ' | sed 's/^/   /'
    echo "Done. Password logins are off. Keep a backup copy of your private key."
    exit 0
  fi
  sleep 1
done
rm -f "$READY"
undo
echo "No key login got through in 90 s, so the change was ROLLED BACK. SSH is as it was before."
exit 1
