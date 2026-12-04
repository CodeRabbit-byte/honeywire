#!/usr/bin/env bash
# Runs as the normal Pi user after every deploy: tests, then installs and
# (re)starts the collector user unit. Touches no other service.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== tests"
node --test 2>&1 | tail -n 9

mkdir -p data && chmod 700 data
for u in honeypot-collector.service honeypot-watch.service honeypot-notify@.service; do
  install -D -m 0644 "pi/$u" "$HOME/.config/systemd/user/$u"
done
systemctl --user daemon-reload
for u in honeypot-collector honeypot-watch; do
  systemctl --user reset-failed "$u.service" 2>/dev/null || true
  systemctl --user enable "$u.service" >/dev/null 2>&1
  systemctl --user restart "$u.service"
  echo "== $u: $(systemctl --user is-active $u.service)"
done
chmod 600 "$HOME/.ssh/authorized_keys" 2>/dev/null || true

if systemctl is-active --quiet honeypot-sensor.service; then
  if ! diff -rq sensor /opt/honeypot/sensor >/dev/null 2>&1 || ! diff -rq lib /opt/honeypot/lib >/dev/null 2>&1; then
    echo "== sensor code changed: run background\\root.cmd to copy it into /opt/honeypot"
  fi
else
  echo "== sensor not running yet: run background\\root.cmd (asks for the Pi's sudo password)"
fi
