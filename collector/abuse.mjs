// Daily AbuseIPDB bulk report of the internet trap's attackers.
//
// One bulk upload a day (the free tier allows 5), at most 9,999 rows (the
// CSV limit is 10,000 lines including the heading). Only public addresses
// that hit the internet trap are reported; LAN addresses never are. The
// comment says what happened and nothing about this network: no ports, no
// passwords tried, no addresses of ours.

import fs from 'node:fs';
import { isIP } from 'node:net';
import { isLan } from '../lib/net.mjs';

export const BULK_URL = 'https://api.abuseipdb.com/api/v2/bulk-report';
const CATS = { ssh: ['18', '22'], telnet: ['18', '23'] };

export function readAbuseKey(file) {
  try {
    const k = JSON.parse(fs.readFileSync(file, 'utf8')).key;
    return typeof k === 'string' && /^[A-Za-z0-9]{20,200}$/.test(k) ? k : null;
  } catch {
    return null;
  }
}

export function buildCsv(text, max = 9999) {
  const ips = new Map();
  for (const line of String(text ?? '').split('\n')) {
    if (!line) continue;
    let r;
    try { r = JSON.parse(line); } catch { continue; }
    const e = r?.ev;
    if (!e || e.k !== 'hit' || e.role !== 'wan' || !isIP(e.ip) || isLan(e.ip) || !CATS[e.svc]) continue;
    let x = ips.get(e.ip);
    if (!x) { x = { first: r.at, hits: 0, tries: 0, svcs: new Set() }; ips.set(e.ip, x); }
    x.hits++;
    x.tries += e.creds?.length ?? 0;
    x.svcs.add(e.svc);
    if (r.at < x.first) x.first = r.at;
  }
  const rows = [...ips].sort((a, b) => b[1].hits - a[1].hits).slice(0, max).map(([ip, x]) => {
    const cats = [...new Set([...x.svcs].flatMap((s) => CATS[s]))].sort((a, b) => a - b).join(',');
    const what = [...x.svcs].sort().map((s) => s.toUpperCase()).join(' and ');
    const comment = `Unsolicited ${what} connections to a honeypot: ${x.hits} in one day` + (x.tries ? `, ${x.tries} login attempts.` : '.');
    return `${ip},"${cats}",${new Date(x.first).toISOString()},"${comment}"`;
  });
  return { csv: ['IP,Categories,ReportDate,Comment', ...rows].join('\n') + '\n', count: rows.length };
}

// Returns { ok, saved, invalid, status }.
export async function bulkReport(key, csv, fetchImpl = fetch) {
  const form = new FormData();
  form.append('csv', new Blob([csv], { type: 'text/csv' }), 'report.csv');
  let res;
  try {
    res = await fetchImpl(BULK_URL, {
      method: 'POST',
      headers: { Key: key, Accept: 'application/json' },
      body: form,
      signal: AbortSignal.timeout(60000),
    });
  } catch {
    return { ok: false, status: 'network' };
  }
  let body = null;
  try { body = await res.json(); } catch {}
  if (!res.ok) return { ok: false, status: res.status };
  return { ok: true, status: res.status, saved: body?.data?.savedReports ?? 0, invalid: body?.data?.invalidReports?.length ?? 0 };
}
