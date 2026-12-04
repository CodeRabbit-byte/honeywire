// LAN tripwire alerts. The first hit from an address is sent at once; more
// hits from it within the cooldown are folded into one follow-up message.
// A global hourly cap stops any flood from spamming the channel.

import { code } from '../lib/discord.mjs';

const NAMES = {
  ftp: 'FTP', telnet: 'Telnet', smb: 'SMB (Windows file sharing)', rdp: 'Remote Desktop', vnc: 'VNC', http: 'web admin', ssh: 'SSH',
  rtsp: 'camera stream (RTSP)', mqtt: 'smart-home broker (MQTT)', mysql: 'MySQL database', redis: 'Redis database',
};

const clock = (ms) => new Date(ms).toTimeString().slice(0, 8);

export function hitLine(ev, at) {
  let s = `**LAN tripwire:** ${code(ev.ip, 45)} touched fake ${NAMES[ev.svc] ?? ev.svc} on port ${ev.lport} at ${clock(at)}.`;
  if (ev.creds?.length) s += '\nTried: ' + ev.creds.map((c) => code(`${c.u} / ${c.p}`)).join(', ');
  if (ev.ident) s += '\nClient: ' + code(ev.ident);
  if (ev.data) s += '\nSent: ' + code(ev.data, 200);
  return s;
}

// A hit that used one of the canary passwords (fake logins planted in a file).
export function canaryHit(ev, canaries) {
  if (ev.k !== 'hit' || !ev.creds?.length || !canaries.length) return false;
  return ev.creds.some((c) => canaries.includes(c.p) || canaries.includes(c.u));
}

export function canaryLine(ev, at) {
  return `**CANARY TRIPPED:** the fake login from your canary file was tried by ${code(ev.ip, 45)} on fake ${NAMES[ev.svc] ?? ev.svc} ` +
    `(port ${ev.lport}) at ${clock(at)}. Someone has read that file: check the computer it is on.`;
}

export class AlertPolicy {
  constructor({ cooldownMs = 10 * 60000, perHour = 30 } = {}) {
    this.cooldownMs = cooldownMs;
    this.perHour = perHour;
    this.recent = new Map(); // ip -> { until, more, ports:Set }
    this.sent = [];          // times of sent messages, last hour
    this.capNoted = false;
  }

  // Returns the messages to send now for this hit.
  onHit(ev, now, ignore = []) {
    if (ignore.includes(ev.ip)) return [];
    const r = this.recent.get(ev.ip);
    if (r && now < r.until) { r.more++; r.ports.add(ev.lport); return []; }
    this.recent.set(ev.ip, { until: now + this.cooldownMs, more: 0, ports: new Set() });
    return this.budget([hitLine(ev, now)], now);
  }

  // Call every half minute: sends follow-ups for cooldowns that ended.
  tick(now) {
    const out = [];
    for (const [ip, r] of this.recent) {
      if (now < r.until) continue;
      this.recent.delete(ip);
      if (r.more) out.push(`**LAN tripwire:** ${code(ip, 45)} kept going: ${r.more} more hit${r.more === 1 ? '' : 's'} on port${r.ports.size === 1 ? '' : 's'} ${[...r.ports].sort((a, b) => a - b).join(', ')}.`);
    }
    return this.budget(out, now);
  }

  budget(msgs, now) {
    this.sent = this.sent.filter((t) => now - t < 3600000);
    const out = [];
    for (const m of msgs) {
      if (this.sent.length < this.perHour) { this.sent.push(now); out.push(m); this.capNoted = false; }
      else if (!this.capNoted) { this.capNoted = true; out.push('**LAN tripwire:** alert limit reached for this hour; the rest are in the log and the daily digest.'); }
    }
    return out;
  }
}
