#!/usr/bin/env bash
# Root part of the honeypot install. Run with sudo from background\root.cmd.
# Idempotent: safe to run again after a code change.
#
#   sudo bash install-root.sh              install or update
#   sudo bash install-root.sh --new-ports  same, and pick new private extra ports
#   sudo bash install-root.sh --uninstall  remove everything it added
#
# It creates the hpsensor system user, the HMAC key, the one-way FIFO, a
# root-owned copy of the code in /opt/honeypot, the sensor and Pi watch
# system units, the private extra tripwire ports and the ufw rules, and
# turns on automatic security updates (unattended-upgrades, never
# kernel/firmware, never an automatic reboot). It stops or restarts no
# service except its own (and the old user-level Pi watch it replaces).
set -euo pipefail

# SRC is where this script's code is. root.cmd first copies the code into a
# root-only folder and checks it matches the PC's copy, then runs it from
# there with HONEYPOT_OWNER and HONEYPOT_PROJECT set (see background\root.ps1),
# so code in the user's folder is never run as root unchecked.
SRC="$(cd "$(dirname "$0")/.." && pwd)"
OWNER="${HONEYPOT_OWNER:-$(stat -c %U "$SRC")}"
PROJECT="${HONEYPOT_PROJECT:-$SRC}"
# The home network range (for example 10.0.0.0/24), from the Pi's own
# address; set LAN_CIDR=... to override.
LAN_CIDR="${LAN_CIDR:-$(bash "$SRC/pi/lan-cidr.sh")}" || { echo "could not work out the home network range; run with LAN_CIDR=192.168.x.0/24"; exit 1; }

[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 1; }
[ "$OWNER" != root ] || { echo "the project folder must belong to the normal user"; exit 1; }
[[ "$OWNER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || { echo "unexpected owner name: $OWNER"; exit 1; }
OWNER_HOME="$(getent passwd "$OWNER" | cut -d: -f6)"
[[ "$OWNER_HOME" =~ ^/[A-Za-z0-9._/-]+$ ]] || { echo "unexpected home folder for $OWNER"; exit 1; }
[[ "$PROJECT" =~ ^/[A-Za-z0-9._/-]+$ && "$PROJECT" != *..* ]] || { echo "unexpected project folder: $PROJECT"; exit 1; }
DATA="$PROJECT/data"

# Anything in the user's folders is read, written or removed as that user,
# never as root, so a swapped-in symlink cannot steer root anywhere.
as_owner() { setpriv --reuid="$OWNER" --regid="$(id -g "$OWNER")" --init-groups --reset-env -- "$@"; }

# The port lists come from lib/config.mjs, so the firewall always matches
# what the sensor opens.
ports() { /usr/bin/node --input-type=module -e "const c = await import('file://$SRC/lib/config.mjs'); console.log(c.$1.map((p) => p.port).join(','))"; }
LAN_PORTS="$(ports LAN_PORTS)"
WAN_PORTS="$(ports WAN_PORTS)"
[[ "$LAN_PORTS" =~ ^[0-9,]+$ && "$WAN_PORTS" =~ ^[0-9,]+$ ]] || { echo "could not read the port lists from lib/config.mjs"; exit 1; }

# Removes every ufw rule this script added (they all carry a "honeypot"
# comment), whatever port list they were made with.
drop_rules() {
  local n
  for n in $(ufw status numbered | grep -E '# honeypot' | sed -E 's/^\[ *([0-9]+)\].*/\1/' | sort -rn); do
    ufw --force delete "$n" >/dev/null
  done
}

if [ "${1:-}" = "--uninstall" ]; then
  systemctl disable --now honeypot-sensor.service honeypot-watch.service 2>/dev/null || true
  rm -rf /etc/systemd/system/honeypot-sensor.service /etc/systemd/system/honeypot-sensor.service.d \
    /etc/systemd/system/honeypot-watch.service /etc/systemd/system/honeypot-notify@.service
  systemctl daemon-reload
  drop_rules
  rm -rf /opt/honeypot /etc/honeypot /etc/tmpfiles.d/honeypot.conf /run/honeypot /run/honeypot-watch /var/lib/honeypot-watch
  rm -f /etc/apt/apt.conf.d/52honeypot-unattended /etc/apt/apt.conf.d/21honeypot-auto-upgrades
  userdel hpsensor 2>/dev/null || true
  echo "Sensor and root Pi watch removed, with the watch's settings (honey file list)."
  echo "The collector user unit and ~/honeypot/data are left; deploy-pi.cmd brings back a user-level Pi watch."
  exit 0
fi
NEW_PORTS=0
[ "${1:-}" = "--new-ports" ] && NEW_PORTS=1

echo "== user"
id hpsensor >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin hpsensor

echo "== key"
install -d -m 0755 /etc/honeypot
if [ ! -s /etc/honeypot/hmac.key ]; then
  (umask 077; /usr/bin/node -e 'process.stdout.write(require("crypto").randomBytes(32).toString("hex"))' > /etc/honeypot/hmac.key)
fi
chown "$OWNER:$OWNER" /etc/honeypot/hmac.key
chmod 0400 /etc/honeypot/hmac.key

echo "== one-way pipe"
cat > /etc/tmpfiles.d/honeypot.conf <<EOF
# honeypot: the sensor (group hpsensor) may only write, $OWNER reads.
d /run/honeypot 0750 $OWNER hpsensor -
p /run/honeypot/events 0620 $OWNER hpsensor -
EOF
if [ -e /run/honeypot/events ] && [ ! -p /run/honeypot/events ]; then rm -f /run/honeypot/events; fi
systemd-tmpfiles --create /etc/tmpfiles.d/honeypot.conf

echo "== private extra tripwire ports"
EXTRA=/etc/honeypot/extra-ports.json
if [ ! -s "$EXTRA" ] || [ "$NEW_PORTS" = 1 ]; then
  # Ports already listening (the sensor's own current extras count as free).
  in_use="$(ss -tlnH | awk '{print $4}' | sed -E 's/.*:([0-9]+)$/\1/' | sort -un | tr '\n' ',')"
  (umask 077; /usr/bin/node --input-type=module -e "
    const c = await import('file://$SRC/lib/config.mjs');
    const fs = await import('node:fs');
    const { randomInt } = await import('node:crypto');
    let mine = [];
    try { mine = c.parseExtraPorts(fs.readFileSync('$EXTRA', 'utf8')).map((p) => p.port); } catch {}
    const busy = process.argv[1].split(',').filter(Boolean).map(Number).filter((p) => !mine.includes(p));
    console.log(JSON.stringify(c.pickExtraPorts(busy, (n) => randomInt(n))));" "$in_use" > "$EXTRA.new")
  mv "$EXTRA.new" "$EXTRA"
  echo "   picked new ones"
fi
chown root:root "$EXTRA"; chmod 0600 "$EXTRA"
EXTRA_PORTS="$(/usr/bin/node --input-type=module -e "
  const c = await import('file://$SRC/lib/config.mjs');
  const fs = await import('node:fs');
  console.log(c.parseExtraPorts(fs.readFileSync('$EXTRA', 'utf8')).map((p) => p.port).join(','));")" \
  || { echo "$EXTRA is not valid; fix it or run with --new-ports"; exit 1; }
[[ "$EXTRA_PORTS" =~ ^[0-9,]*$ ]] || { echo "could not read $EXTRA"; exit 1; }
install -d -m 0755 /etc/systemd/system/honeypot-sensor.service.d
{
  echo "# Written by install-root.sh: lets the sensor bind its private extra ports."
  echo "[Service]"
  for p in ${EXTRA_PORTS//,/ }; do echo "SocketBindAllow=tcp:$p"; done
} > /etc/systemd/system/honeypot-sensor.service.d/extra-ports.conf
chmod 0600 /etc/systemd/system/honeypot-sensor.service.d/extra-ports.conf
echo "   $(echo "$EXTRA_PORTS" | tr ',' '\n' | grep -c . || true) private port(s) (list: sudo cat $EXTRA)"

echo "== code -> /opt/honeypot (root-owned, read-only to the sensor and the Pi watch)"
rm -rf /opt/honeypot.new
install -d -m 0755 /opt/honeypot.new
cp -r "$SRC/sensor" "$SRC/lib" "$SRC/watch" "$SRC/package.json" /opt/honeypot.new/
install -d -m 0755 /opt/honeypot.new/tools
cp "$SRC/tools/notify.mjs" /opt/honeypot.new/tools/
chown -R root:root /opt/honeypot.new
chmod -R u=rwX,go=rX /opt/honeypot.new
rm -rf /opt/honeypot.old
[ -d /opt/honeypot ] && mv /opt/honeypot /opt/honeypot.old
mv /opt/honeypot.new /opt/honeypot
rm -rf /opt/honeypot.old

echo "== sensor unit"
install -m 0644 "$SRC/pi/honeypot-sensor.service" /etc/systemd/system/honeypot-sensor.service
systemctl daemon-reload
systemctl enable honeypot-sensor.service >/dev/null
systemctl restart honeypot-sensor.service

echo "== Pi watch, as root"
# The webhook, settings (honey file list, trusted PC) and state move into
# root-only places, out of reach of the normal user. Each is read from the
# user's data/ as that user, never as root.
install -d -m 0700 /var/lib/honeypot-watch
# Webhook: copied every run, so a new one set with discord.cmd takes effect.
if as_owner cat "$DATA/discord.json" > /etc/honeypot/discord.json.new 2>/dev/null \
  && /usr/bin/node --input-type=module -e "const d = await import('file://$SRC/lib/discord.mjs'); process.exit(d.readWebhook('/etc/honeypot/discord.json.new') ? 0 : 1)"; then
  chmod 0600 /etc/honeypot/discord.json.new; mv /etc/honeypot/discord.json.new /etc/honeypot/discord.json
else
  rm -f /etc/honeypot/discord.json.new
  echo "   no valid webhook in data/discord.json (run discord.cmd, then root.cmd again)"
fi
chmod 0600 /etc/honeypot/discord.json 2>/dev/null || true
if systemctl --user -M "$OWNER@" is-active --quiet honeypot-watch.service 2>/dev/null; then
  systemctl --user -M "$OWNER@" disable --now honeypot-watch.service >/dev/null 2>&1 || true
  echo "   stopped the user-level Pi watch"
fi
as_owner rm -f "$OWNER_HOME/.config/systemd/user/honeypot-watch.service"
systemctl --user -M "$OWNER@" daemon-reload 2>/dev/null || true
# Settings: once, from the "watch" part of data/config.json. The honey file
# list and trusted PC are then removed from data/config.json.
if [ ! -s /etc/honeypot/watch.json ]; then
  (umask 077; as_owner cat "$DATA/config.json" 2>/dev/null | /usr/bin/node -e '
    let c = {}; try { c = JSON.parse(require("fs").readFileSync(0, "utf8")); } catch {}
    const w = c && typeof c.watch === "object" && c.watch ? c.watch : {};
    process.stdout.write(JSON.stringify(w, null, 2) + "\n");' > /etc/honeypot/watch.json)
  echo "   settings moved to /etc/honeypot/watch.json (edit with sudo)"
fi
chmod 0600 /etc/honeypot/watch.json
as_owner /usr/bin/node -e '
  const fs = require("fs"), f = process.argv[1];
  let c; try { c = JSON.parse(fs.readFileSync(f, "utf8")); } catch { process.exit(0); }
  if (!c.watch || (!("honeyFiles" in c.watch) && !("trustedSsh" in c.watch))) process.exit(0);
  delete c.watch.honeyFiles; delete c.watch.trustedSsh;
  fs.writeFileSync(f + ".tmp", JSON.stringify(c, null, 2) + "\n", { mode: 0o600 }); fs.renameSync(f + ".tmp", f);' "$DATA/config.json"
# State (which honey files it made, baselines): once, then removed from data/.
if [ ! -s /var/lib/honeypot-watch/state.json ]; then
  (umask 077; as_owner cat "$DATA/watch.json" 2>/dev/null | /usr/bin/node -e '
    let s = {}; try { s = JSON.parse(require("fs").readFileSync(0, "utf8")); } catch {}
    process.stdout.write(JSON.stringify(s && typeof s === "object" ? s : {}) + "\n");' > /var/lib/honeypot-watch/state.json)
fi
as_owner rm -f "$DATA/watch.json" "$DATA/watch-alive.json" "$DATA/honey.list"
sed -e "s|@OWNER@|$OWNER|g" -e "s|@HOME@|$OWNER_HOME|g" -e "s|@DATA@|$DATA|g" "$SRC/pi/root/honeypot-watch.service" > /etc/systemd/system/honeypot-watch.service
install -m 0644 "$SRC/pi/root/honeypot-notify@.service" /etc/systemd/system/honeypot-notify@.service
systemctl daemon-reload
systemctl enable honeypot-watch.service >/dev/null
systemctl reset-failed honeypot-watch.service 2>/dev/null || true
systemctl restart honeypot-watch.service

echo "== firewall (LAN $LAN_PORTS + private, internet $WAN_PORTS)"
drop_rules
ufw allow proto tcp from "$LAN_CIDR" to any port "$LAN_PORTS" comment 'honeypot LAN tripwire'
if [ -n "$EXTRA_PORTS" ]; then
  ufw allow proto tcp from "$LAN_CIDR" to any port "$EXTRA_PORTS" comment 'honeypot LAN tripwire (private)' >/dev/null
  ufw deny proto tcp from ::/0 to any port "$EXTRA_PORTS" comment 'honeypot: no IPv6' >/dev/null
fi
ufw allow proto tcp from 0.0.0.0/0 to any port "$WAN_PORTS" comment 'honeypot internet trap (IPv4)'
# IPv6 backstop: the sensor binds IPv4 only and its unit denies AF_INET6, but
# deny these ports over IPv6 too so nothing is ever exposed on the Pi's public
# IPv6 address if the bind or unit ever changes.
ufw deny proto tcp from ::/0 to any port "$LAN_PORTS" comment 'honeypot: no IPv6'
ufw deny proto tcp from ::/0 to any port "$WAN_PORTS" comment 'honeypot: no IPv6'

echo "== automatic security updates"
export DEBIAN_FRONTEND=noninteractive
if ! dpkg -s unattended-upgrades >/dev/null 2>&1; then
  apt-get update -qq
  apt-get install -y -qq unattended-upgrades >/dev/null
fi
cat > /etc/apt/apt.conf.d/52honeypot-unattended <<'EOF'
// Added by honeypot/pi/install-root.sh.
Unattended-Upgrade::Origins-Pattern {
  "origin=Debian,codename=${distro_codename}-security,label=Debian-Security";
  "origin=Debian,codename=${distro_codename},label=Debian";
  "site=deb.nodesource.com";
  "site=archive.raspberrypi.com";
  "site=pkg.cloudflare.com";
};
// This Pi runs a hand-installed kernel: kernel, firmware and bootloader
// packages are never upgraded automatically (the Pi watch reports them).
Unattended-Upgrade::Package-Blacklist {
  "linux-image-"; "linux-headers-"; "linux-kbuild-"; "linux-libc-dev";
  "raspi-firmware"; "rpi-eeprom"; "raspberrypi-kernel"; "raspberrypi-bootloader";
};
Unattended-Upgrade::Automatic-Reboot "false";
EOF
cat > /etc/apt/apt.conf.d/21honeypot-auto-upgrades <<'EOF'
// Added by honeypot/pi/install-root.sh: refresh lists and install allowed updates daily.
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
systemctl enable --now apt-daily.timer apt-daily-upgrade.timer >/dev/null 2>&1 || true
echo "   checking which updates would install now (dry run, at most 2 minutes)..."
# Bounded: an earlier unbounded dry run hung and held the apt lock.
timeout --kill-after=10 120 unattended-upgrade --dry-run -v 2>&1 | grep -E "Allowed origins|Packages that will be upgraded|No packages found" | sed 's/^/   /' | head -5 || true

sleep 2
echo "== result"
systemctl --no-pager --lines=3 status honeypot-sensor.service | head -n 12 || true
echo "Pi watch (root): $(systemctl is-active honeypot-watch.service)"
ufw status | grep -i honeypot || true
