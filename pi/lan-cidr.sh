#!/usr/bin/env bash
# Prints the home network range the Pi is on, for example 10.0.0.0/24,
# worked out from its address on the default-route interface. Used by
# install-root.sh (firewall rules) and ssh-harden.sh (AllowUsers), so no
# address is written into the code. Fails unless the range is private
# (10/8, 172.16/12, 192.168/16) and between /16 and /30.
set -euo pipefail

dev="$(ip -4 route show default | awk '{ for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit } }')"
[ -n "$dev" ] || { echo "no default route" >&2; exit 1; }
addr="$(ip -4 -o addr show dev "$dev" | awk '{ print $4; exit }')"
[[ "$addr" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$ ]] || { echo "no IPv4 address on $dev" >&2; exit 1; }

cidr="$(/usr/bin/node -e '
  const [a, p] = process.argv[1].split("/");
  const bits = Number(p);
  const n = a.split(".").reduce((x, o) => x * 256 + Number(o), 0);
  const net = n - (n % 2 ** (32 - bits));
  console.log([24, 16, 8, 0].map((s) => Math.floor(net / 2 ** s) % 256).join(".") + "/" + bits);
' "$addr")"

[[ "$cidr" =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)[0-9.]+/(1[6-9]|2[0-9]|30)$ ]] || { echo "not a private home range: $cidr" >&2; exit 1; }
echo "$cidr"
