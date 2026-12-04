// Daily summary of one day's log file, posted once a day.

import { code } from '../lib/discord.mjs';
import { ATTRIBUTION } from './geo.mjs';

const MAX_KEYS = 50000;

function bump(map, key, by = 1) {
  if (map.has(key) || map.size < MAX_KEYS) map.set(key, (map.get(key) ?? 0) + by);
}

const top = (map, n) => [...map].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, n);

export function summarize(text) {
  const s = {
    wan: 0, wanSvc: new Map(), wanIps: new Map(), creds: new Map(), idents: new Map(), users: new Map(), passwords: new Map(),
    lan: 0, lanIps: new Map(), refused: 0, suppressed: 0, lost: 0, starts: 0, badLines: 0,
  };
  for (const line of (text ?? '').split('\n')) {
    if (!line) continue;
    let r;
    try { r = JSON.parse(line); } catch { s.badLines++; continue; }
    const e = r?.ev;
    if (!e) continue;
    if (e.k === 'hit' && e.role === 'wan') {
      s.wan++;
      bump(s.wanSvc, e.svc);
      bump(s.wanIps, e.ip);
      for (const c of e.creds ?? []) { bump(s.creds, `${c.u} / ${c.p}`); bump(s.users, c.u); bump(s.passwords, c.p); }
      if (e.ident) bump(s.idents, e.ident);
    } else if (e.k === 'hit' && e.role === 'lan') {
      s.lan++;
      bump(s.lanIps, e.ip);
    } else if (e.k === 'drop') {
      s.refused += e.conns; s.suppressed += e.events; s.lost += e.lost;
    } else if (e.k === 'start') {
      s.starts++;
    }
  }
  return s;
}

export function digestText(day, s, extra = {}) {
  const lines = [`**Honeypot digest for ${day}**`];
  if (!s.wan) lines.push('Internet trap: no connections.');
  else {
    const svc = top(s.wanSvc, 5).map(([k, v]) => `${k} ${v}`).join(', ');
    lines.push(`Internet trap: ${s.wan} connections from ${s.wanIps.size} addresses (${svc}).`);
    const cc = (ip) => { const c = extra.geo?.lookup(ip); return c ? ` (${c})` : ''; };
    lines.push('Top addresses: ' + top(s.wanIps, 5).map(([k, v]) => `${code(k, 45)}${cc(k)} ${v}`).join(', '));
    if (extra.geo) {
      const byCountry = new Map();
      for (const [ip, n] of s.wanIps) bump(byCountry, extra.geo.lookup(ip) ?? '??', n);
      lines.push('Top countries: ' + top(byCountry, 6).map(([k, v]) => `${k} ${v}`).join(', '));
    }
    if (s.creds.size) lines.push('Top logins tried: ' + top(s.creds, 8).map(([k, v]) => `${code(k, 60)} ${v}`).join(', '));
    if (s.idents.size) lines.push('Top SSH clients: ' + top(s.idents, 4).map(([k, v]) => `${code(k, 60)} ${v}`).join(', '));
  }
  lines.push(s.lan
    ? `LAN tripwire: ${s.lan} hits from ` + top(s.lanIps, 5).map(([k, v]) => `${code(k, 45)} ${v}`).join(', ')
    : 'LAN tripwire: no hits.');
  const dropped = [];
  if (s.refused) dropped.push(`${s.refused} connections refused by limits`);
  if (s.suppressed) dropped.push(`${s.suppressed} events over the per-address budget`);
  if (s.lost) dropped.push(`${s.lost} lines lost on the pipe`);
  if (extra.skipped) dropped.push(`${extra.skipped} events past the daily log cap`);
  if (dropped.length) lines.push('Not logged: ' + dropped.join('; ') + '.');
  if (s.starts > 1) lines.push(`Sensor restarted ${s.starts - 1} time${s.starts === 2 ? '' : 's'}.`);
  if (extra.note) lines.push(extra.note);
  if (extra.hash) lines.push(`Log fingerprint (SHA-256): ${code(extra.hash, 64)}`);
  if (extra.geo && s.wan) lines.push(ATTRIBUTION);
  return lines.join('\n');
}
