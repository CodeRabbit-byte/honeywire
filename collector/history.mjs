// Long-term history, the log fingerprint and the weekly report.
//
// When a day's digest is done, one small record of that day (counts and top
// lists, a few KB) is added to data/history.json. Trends survive after the
// 30-day raw logs are deleted, and the weekly report never has to re-read two
// weeks of raw logs.
//
// The fingerprint is the SHA-256 of the day's whole log. It goes out in the
// daily digest, so Discord holds a copy the Pi cannot change: if the log is
// edited later, `node tools/verify-log.mjs <day>` gives a different value.

import { createHash } from 'node:crypto';
import { code } from '../lib/discord.mjs';
import { ATTRIBUTION } from './geo.mjs';

const top = (map, n) => [...map].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, n);

export const logHash = (text) => createHash('sha256').update(text ?? '', 'utf8').digest('hex');

// One day's record from a summarize() result (null for a day with no log).
export function dayRecord(s, { lookup = null, hash = null } = {}) {
  if (!s) return { wan: 0, lan: 0, ips: 0 };
  const countries = new Map();
  if (lookup) for (const [ip, n] of s.wanIps) { const c = lookup(ip) ?? '??'; countries.set(c, (countries.get(c) ?? 0) + n); }
  const rec = {
    wan: s.wan, lan: s.lan, ips: s.wanIps.size,
    svc: Object.fromEntries(s.wanSvc),
    users: top(s.users, 25), passwords: top(s.passwords, 25),
    idents: top(s.idents, 10), countries: top(countries, 15),
    lanIps: top(s.lanIps, 10),
  };
  if (hash) rec.hash = hash;
  return rec;
}

// Adds a day, keeping at most `keep` days (about two years by default).
export function addDay(history, day, rec, keep = 800) {
  const days = { ...(history?.days ?? {}), [day]: rec };
  const keys = Object.keys(days).sort();
  for (const k of keys.slice(0, Math.max(0, keys.length - keep))) delete days[k];
  return { ...(history ?? {}), days };
}

// The n day keys ending at `last` (inclusive), oldest first.
export function lastDays(last, n) {
  const [y, m, d] = last.split('-').map(Number);
  const p = (x) => String(x).padStart(2, '0');
  const out = [];
  for (let i = n - 1; i >= 0; i--) {
    const t = new Date(y, m - 1, d - i, 12);
    out.push(`${t.getFullYear()}-${p(t.getMonth() + 1)}-${p(t.getDate())}`);
  }
  return out;
}

function change(now, before) {
  if (!before) return now ? 'none the week before' : '';
  const pct = Math.round(((now - before) / before) * 100);
  return `week before ${before}, ${pct >= 0 ? '+' : ''}${pct}%`;
}

// The weekly report for the 7 days ending at `last`, or null with no data.
export function weeklyText(history, last) {
  const days = history?.days ?? {};
  const week = lastDays(last, 7);
  const prev = lastDays(week[0], 8).slice(0, 7);
  const have = week.filter((d) => days[d]);
  if (!have.length) return null;
  const sum = (list, f) => list.reduce((a, d) => a + (days[d]?.[f] ?? 0), 0);
  const merge = (list, f) => {
    const m = new Map();
    for (const d of list) for (const [k, v] of days[d]?.[f] ?? []) m.set(k, (m.get(k) ?? 0) + v);
    return m;
  };
  const prevHave = prev.some((d) => days[d]);
  const wan = sum(week, 'wan');
  const lan = sum(week, 'lan');
  let attrib = false;
  const lines = [`**Honeypot week ${week[0]} to ${last}**` + (have.length < 7 ? ` (${have.length} of 7 days recorded)` : '')];
  if (!wan) lines.push('Internet trap: no connections.');
  else {
    const vs = prevHave ? change(wan, sum(prev, 'wan')) : '';
    lines.push(`Internet trap: ${wan} connections${vs ? ` (${vs})` : ''}.`);
    const busiest = have.reduce((a, d) => ((days[d].wan ?? 0) > (days[a].wan ?? 0) ? d : a), have[0]);
    lines.push(`Busiest day: ${busiest} with ${days[busiest].wan}.`);
    const users = merge(week, 'users');
    const passwords = merge(week, 'passwords');
    const countries = merge(week, 'countries');
    if (users.size) lines.push('Top usernames: ' + top(users, 8).map(([k, v]) => `${code(k, 40)} ${v}`).join(', '));
    if (passwords.size) lines.push('Top passwords: ' + top(passwords, 8).map(([k, v]) => `${code(k, 40)} ${v}`).join(', '));
    if (countries.size) lines.push('Top countries: ' + top(countries, 8).map(([k, v]) => `${k} ${v}`).join(', '));
    // SSH client names seen this week and never in any earlier recorded day.
    const earlier = new Set();
    for (const [d, r] of Object.entries(days)) if (d < week[0]) for (const [k] of r.idents ?? []) earlier.add(k);
    const fresh = top(merge(week, 'idents'), 50).filter(([k]) => !earlier.has(k)).slice(0, 4);
    if (fresh.length && Object.keys(days).some((d) => d < week[0])) lines.push('New SSH clients: ' + fresh.map(([k, v]) => `${code(k, 60)} ${v}`).join(', '));
    attrib = countries.size > 0;
  }
  const lanVs = prevHave ? change(lan, sum(prev, 'lan')) : '';
  lines.push(lan ? `LAN tripwire: ${lan} hits${lanVs ? ` (${lanVs})` : ''}.` : 'LAN tripwire: no hits.');
  if (attrib) lines.push(ATTRIBUTION);
  return lines.join('\n');
}
