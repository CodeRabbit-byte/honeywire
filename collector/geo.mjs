// Country of an IPv4 address, from DB-IP's free "IP to Country Lite"
// database (CC BY 4.0, https://db-ip.com). It is downloaded once a month,
// cut to IPv4 rows and stored as a compact binary table (about 10 bytes a
// row). Lookups are local: no address is ever sent anywhere.

import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import readline from 'node:readline';
import { Readable } from 'node:stream';

export const ATTRIBUTION = 'Countries: IP Geolocation by DB-IP <https://db-ip.com>';
const MAX_DOWNLOAD = 60 * 1024 * 1024;

export function ipToInt(ip) {
  const p = String(ip).split('.');
  if (p.length !== 4) return null;
  let n = 0;
  for (const s of p) {
    if (!/^\d{1,3}$/.test(s) || Number(s) > 255) return null;
    n = n * 256 + Number(s);
  }
  return n;
}

const month = (d) => `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}`;
export const urlFor = (m) => `https://download.db-ip.com/free/dbip-country-lite-${m}.csv.gz`;

// Builds the table from CSV lines "start,end,CC" (IPv6 rows are skipped).
export async function buildTable(lines) {
  const starts = [], ends = [], idx = [];
  const codes = [], codeIdx = new Map();
  for await (const raw of lines) {
    const [a, b, c] = raw.trim().split(',');
    if (!c || a.includes(':')) continue;
    const s = ipToInt(a), e = ipToInt(b);
    const cc = c.replace(/"/g, '');
    if (s === null || e === null || !/^[A-Z]{2}$/.test(cc)) continue;
    if (!codeIdx.has(cc)) { codeIdx.set(cc, codes.length); codes.push(cc); }
    starts.push(s); ends.push(e); idx.push(codeIdx.get(cc));
  }
  const order = starts.map((_, i) => i).sort((x, y) => starts[x] - starts[y]);
  return {
    codes,
    starts: Uint32Array.from(order, (i) => starts[i]),
    ends: Uint32Array.from(order, (i) => ends[i]),
    idx: Uint16Array.from(order, (i) => idx[i]),
  };
}

export function lookupIn(t, ip) {
  const n = ipToInt(ip);
  if (n === null || !t.starts.length) return null;
  let lo = 0, hi = t.starts.length - 1, found = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (t.starts[mid] <= n) { found = mid; lo = mid + 1; } else hi = mid - 1;
  }
  return found >= 0 && n <= t.ends[found] ? t.codes[t.idx[found]] : null;
}

export function save(dir, t, meta) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const n = t.starts.length;
  const buf = Buffer.alloc(4 + n * 10);
  buf.writeUInt32LE(n, 0);
  Buffer.from(t.starts.buffer).copy(buf, 4);
  Buffer.from(t.ends.buffer).copy(buf, 4 + n * 4);
  Buffer.from(t.idx.buffer).copy(buf, 4 + n * 8);
  fs.writeFileSync(path.join(dir, 'country-v4.bin.tmp'), buf);
  fs.renameSync(path.join(dir, 'country-v4.bin.tmp'), path.join(dir, 'country-v4.bin'));
  fs.writeFileSync(path.join(dir, 'meta.json'), JSON.stringify({ ...meta, codes: t.codes, rows: n }) + '\n');
}

export function load(dir) {
  try {
    const meta = JSON.parse(fs.readFileSync(path.join(dir, 'meta.json'), 'utf8'));
    const buf = fs.readFileSync(path.join(dir, 'country-v4.bin'));
    const n = buf.readUInt32LE(0);
    if (n !== meta.rows || buf.length !== 4 + n * 10) return null;
    const copy = (off, len) => buf.buffer.slice(buf.byteOffset + off, buf.byteOffset + off + len);
    const t = {
      codes: meta.codes,
      starts: new Uint32Array(copy(4, n * 4)),
      ends: new Uint32Array(copy(4 + n * 4, n * 4)),
      idx: new Uint16Array(copy(4 + n * 8, n * 2)),
    };
    return { meta, lookup: (ip) => lookupIn(t, ip) };
  } catch {
    return null;
  }
}

// Downloads this month's file (or last month's, early in a month) if the
// stored one is older. Returns true if the table is current.
export async function update(dir, now = Date.now(), fetchImpl = fetch) {
  const d = new Date(now);
  const want = month(d);
  let meta = null;
  try { meta = JSON.parse(fs.readFileSync(path.join(dir, 'meta.json'), 'utf8')); } catch {}
  if (meta?.month === want) return true;
  const prev = month(new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() - 1, 1)));
  for (const m of [want, prev]) {
    if (meta?.month === m) return true;
    let res;
    try { res = await fetchImpl(urlFor(m), { signal: AbortSignal.timeout(120000) }); } catch { continue; }
    if (!res.ok || !res.body) continue;
    let seen = 0;
    const body = Readable.fromWeb(res.body);
    body.on('data', (c) => { seen += c.length; if (seen > MAX_DOWNLOAD) body.destroy(new Error('download too big')); });
    const gunzip = body.pipe(zlib.createGunzip());
    body.on('error', (e) => gunzip.destroy(e));
    try {
      const t = await buildTable(readline.createInterface({ input: gunzip, crlfDelay: Infinity }));
      if (t.starts.length < 1000) continue;
      save(dir, t, { month: m, source: urlFor(m), fetched: now });
      return true;
    } catch {
      continue;
    }
  }
  return false;
}
