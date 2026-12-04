// New-device-on-the-network alerts.
//
// Every 5 minutes the collector sends one tiny UDP packet to port 9 (the
// "discard" port) of every address on the Pi's own subnet. That makes the
// kernel ask "who has this address?" (ARP), and every device that is on the
// network answers. The answers land in /proc/net/arp, which is read without
// root. For the first 24 hours devices are only learned. After that, a MAC
// address never seen before gets an alert, and a change of the router's MAC
// address (a sign of someone impersonating the router) gets a warning.

import fs from 'node:fs';
import os from 'node:os';
import dgram from 'node:dgram';
import { code } from '../lib/discord.mjs';

const HOUR = 3600000;
const MAC_RE = /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/;

export function parseArp(text) {
  const out = [];
  for (const line of String(text).split('\n').slice(1)) {
    const f = line.trim().split(/\s+/);
    if (f.length < 6) continue;
    const [ip, , flags, mac, , dev] = f;
    const m = mac.toLowerCase();
    if (!(Number.parseInt(flags, 16) & 0x2) || !MAC_RE.test(m) || m === '00:00:00:00:00:00') continue;
    out.push({ ip, mac: m, dev });
  }
  return out;
}

// Default route from /proc/net/route: { iface, gateway }.
export function parseRoute(text) {
  for (const line of String(text).split('\n').slice(1)) {
    const f = line.trim().split(/\s+/);
    if (f.length < 3 || f[1] !== '00000000') continue;
    const g = Number.parseInt(f[2], 16);
    return { iface: f[0], gateway: [g & 255, (g >>> 8) & 255, (g >>> 16) & 255, g >>> 24].join('.') };
  }
  return null;
}

// Every host address of a subnet, except our own; null if bigger than /22.
export function subnetHosts(address, netmask) {
  const toInt = (s) => s.split('.').reduce((a, b) => ((a << 8) | Number(b)) >>> 0, 0);
  const toIp = (n) => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
  const mask = toInt(netmask), self = toInt(address);
  const size = (~mask >>> 0) + 1;
  if (size > 1024 || size < 4) return null;
  const net = (self & mask) >>> 0;
  const hosts = [];
  for (let i = 1; i < size - 1; i++) if (net + i !== self) hosts.push(toIp(net + i));
  return hosts;
}

export const randomMac = (mac) => /^.[26ae]/.test(mac);

export class Devices {
  constructor(state = {}, now = Date.now(), { learnMs = 24 * HOUR, perHour = 10, maxKnown = 2000 } = {}) {
    this.s = { since: now, learned: false, known: {}, gateway: null, ...state };
    this.learnMs = learnMs;
    this.perHour = perHour;
    this.maxKnown = maxKnown;
    this.sent = [];
    this.changed = false;
  }

  state() { return this.s; }

  observe(entries, now, gatewayIp) {
    const out = [];
    const learning = now - this.s.since < this.learnMs;
    for (const { ip, mac } of entries) {
      const k = this.s.known[mac];
      if (k) {
        if (k.ip !== ip || now - k.last > HOUR) { k.ip = ip; k.last = now; this.changed = true; }
        continue;
      }
      if (Object.keys(this.s.known).length >= this.maxKnown) continue;
      this.s.known[mac] = { ip, first: now, last: now };
      this.changed = true;
      if (!learning) {
        out.push(`**New device on your network:** ${code(mac)} at ${code(ip)}` +
          (randomMac(mac) ? ' (private/random MAC, usually a phone, tablet or laptop).' : '.') +
          " If you don't recognise it, change the WiFi password.");
      }
    }
    if (!learning && !this.s.learned) {
      this.s.learned = true;
      this.changed = true;
      out.unshift(`**Honeypot:** learned ${Object.keys(this.s.known).length} devices on your network. From now on, new ones are alerted.`);
    }
    const gw = entries.find((e) => e.ip === gatewayIp);
    if (gw) {
      if (this.s.gateway && this.s.gateway.ip === gw.ip && this.s.gateway.mac !== gw.mac) {
        out.push(`**Network warning:** the router (${code(gw.ip)}) answered from a different MAC: ${code(this.s.gateway.mac)} before, ${code(gw.mac)} now.` +
          ' If you did not replace the router, another device may be impersonating it to intercept traffic.');
      }
      if (!this.s.gateway || this.s.gateway.mac !== gw.mac || this.s.gateway.ip !== gw.ip) {
        this.s.gateway = { ip: gw.ip, mac: gw.mac };
        this.changed = true;
      }
    }
    return this.budget(out, now);
  }

  budget(msgs, now) {
    this.sent = this.sent.filter((t) => now - t < HOUR);
    const out = [];
    for (const m of msgs) {
      if (this.sent.length < this.perHour) { this.sent.push(now); out.push(m); }
    }
    return out;
  }
}

// Sends the 1-byte UDP packets that make devices show up in the ARP table.
export async function sweep() {
  const route = parseRoute(fs.readFileSync('/proc/net/route', 'utf8'));
  if (!route) return null;
  const v4 = (os.networkInterfaces()[route.iface] ?? []).find((a) => a.family === 'IPv4' && !a.internal);
  if (!v4) return null;
  const hosts = subnetHosts(v4.address, v4.netmask);
  if (!hosts) return route;
  const sock = dgram.createSocket('udp4');
  sock.on('error', () => {});
  const one = Buffer.from([0]);
  for (const h of hosts) {
    await new Promise((r) => sock.send(one, 9, h, () => r()));
    await new Promise((r) => setTimeout(r, 5));
  }
  sock.close();
  return route;
}
