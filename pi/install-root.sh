#!/usr/bin/env bash
# Root part of the honeypot install. Run with sudo from background\root.cmd.
# Idempotent: safe to run again after a code change.
#
#   sudo bash install-root.sh              install or update
#   sudo bash install-root.sh --uninstall  remove everything it added
#
# It creates the hpsensor system user, the HMAC key, the one-way FIFO, a
# root-owned copy of the sensor code in /opt/honeypot, the sensor system
# unit and two ufw rules, and turns on automatic security updates
# (unattended-upgrades, never kernel/firmware, never an automatic reboot).
# It stops or restarts no other service.
set -euo pipefail

SRC="$(cd "$(dirname "$0")/.." && pwd)"
OWNER="$(stat -c %U "$SRC")"
# The home network range (for example 10.0.0.0/24), from the Pi's own
# address; set LAN_CIDR=... to override.
LAN_CIDR="${LAN_CIDR:-$(bash "$SRC/pi/lan-cidr.sh")}" || { echo "could not work out the home network range; run with LAN_CIDR=192.168.x.0/24"; exit 1; }

[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 1; }
[ "$OWNER" != root ] || { echo "the project folder must belong to the normal user"; exit 1; }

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
  systemctl disable --now honeypot-sensor.service 2>/dev/null || true
  rm -f /etc/systemd/system/honeypot-sensor.service
  systemctl daemon-reload
  drop_rules
  rm -rf /opt/honeypot /etc/honeypot /etc/tmpfiles.d/honeypot.conf /run/honeypot
  rm -f /etc/apt/apt.conf.d/52honeypot-unattended /etc/apt/apt.conf.d/21honeypot-auto-upgrades
  userdel hpsensor 2>/dev/null || true
  echo "Sensor removed. The collector user unit and ~/honeypot/data are left; remove them by hand if wanted."
  exit 0
fi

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

echo "== sensor code -> /opt/honeypot (root-owned, read-only to the sensor)"
rm -rf /opt/honeypot.new
install -d -m 0755 /opt/honeypot.new
cp -r "$SRC/sensor" "$SRC/lib" "$SRC/package.json" /opt/honeypot.new/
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

echo "== firewall (LAN $LAN_PORTS, internet $WAN_PORTS)"
drop_rules
ufw allow proto tcp from "$LAN_CIDR" to any port "$LAN_PORTS" comment 'honeypot LAN tripwire'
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
ufw status | grep -i honeypot || true
