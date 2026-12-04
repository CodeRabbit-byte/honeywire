// The message format on the one-way pipe from the sensor to the collector.
//
// One message per line: 64 hex characters of HMAC-SHA256 over the JSON body,
// one space, the JSON body, a newline. Lines stay under PIPE_BUF (4096 bytes)
// so the kernel writes each one whole. The collector checks the MAC first,
// then parses, then checks the message against a strict allowlist: exact
// keys, types, ranges, enums and printable-ASCII strings. Anything else is
// thrown away and counted.

import { createHmac, timingSafeEqual } from 'node:crypto';
import { isIP } from 'node:net';
import { SERVICES, LIMITS } from './config.mjs';
import { PRINTABLE } from './text.mjs';

export const MAX_LINE = 3800;
const ROLES = new Set(['lan', 'wan']);
const SVCS = new Set(SERVICES);

export function sign(key, body) {
  return createHmac('sha256', key).update(body, 'latin1').digest('hex');
}

// Returns the line to write, or null if the message is too big or not ASCII.
export function encode(key, msg) {
  const body = JSON.stringify(msg);
  if (!PRINTABLE.test(body)) return null;
  const line = sign(key, body) + ' ' + body + '\n';
  return line.length <= MAX_LINE ? line : null;
}

export function decode(key, line) {
  if (typeof line !== 'string' || line.length > MAX_LINE) return { ok: false, why: 'size' };
  if (!PRINTABLE.test(line) || line.charCodeAt(64) !== 0x20 || !/^[0-9a-f]{64}$/.test(line.slice(0, 64))) {
    return { ok: false, why: 'format' };
  }
  const body = line.slice(65);
  const want = Buffer.from(sign(key, body), 'hex');
  const got = Buffer.from(line.slice(0, 64), 'hex');
  if (!timingSafeEqual(want, got)) return { ok: false, why: 'mac' };
  let msg;
  try { msg = JSON.parse(body); } catch { return { ok: false, why: 'json' }; }
  const why = checkMessage(msg);
  return why ? { ok: false, why: 'schema:' + why } : { ok: true, msg };
}

const isObj = (o) => o !== null && typeof o === 'object' && !Array.isArray(o);
const isInt = (n, lo, hi) => Number.isSafeInteger(n) && n >= lo && n <= hi;
const isStr = (s, max) => typeof s === 'string' && s.length <= max && PRINTABLE.test(s);
const onlyKeys = (o, keys) => Object.keys(o).every((k) => keys.includes(k));

export function checkMessage(m) {
  if (!isObj(m) || !onlyKeys(m, ['v', 'run', 'seq', 't', 'ev'])) return 'top';
  if (m.v !== 1) return 'version';
  if (typeof m.run !== 'string' || !/^[0-9a-f]{16}$/.test(m.run)) return 'run';
  if (!isInt(m.seq, 0, Number.MAX_SAFE_INTEGER)) return 'seq';
  if (!isInt(m.t, 1.6e12, 4.1e12)) return 't';
  return checkEvent(m.ev);
}

export function checkEvent(e) {
  if (!isObj(e)) return 'ev';
  if (e.k === 'hit') {
    if (!onlyKeys(e, ['k', 'role', 'svc', 'ip', 'rport', 'lport', 'ms', 'n', 'data', 'ident', 'creds', 'muted'])) return 'hit.keys';
    if (e.muted !== undefined && e.muted !== true) return 'muted';
    if (!ROLES.has(e.role)) return 'role';
    if (!SVCS.has(e.svc)) return 'svc';
    if (typeof e.ip !== 'string' || e.ip.length > 45 || !isIP(e.ip)) return 'ip';
    if (!isInt(e.rport, 0, 65535) || !isInt(e.lport, 1, 65535)) return 'port';
    if (!isInt(e.ms, 0, 600000) || !isInt(e.n, 0, 1e7)) return 'counts';
    if (e.data !== undefined && !isStr(e.data, LIMITS.data)) return 'data';
    if (e.ident !== undefined && !isStr(e.ident, LIMITS.field)) return 'ident';
    if (e.creds !== undefined) {
      if (!Array.isArray(e.creds) || e.creds.length > LIMITS.maxCreds) return 'creds';
      for (const c of e.creds) {
        if (!isObj(c) || !onlyKeys(c, ['u', 'p']) || !isStr(c.u, LIMITS.field) || !isStr(c.p, LIMITS.field)) return 'cred';
      }
    }
    return null;
  }
  if (e.k === 'drop') {
    if (!onlyKeys(e, ['k', 'conns', 'events', 'lost'])) return 'drop.keys';
    for (const f of ['conns', 'events', 'lost']) if (!isInt(e[f], 0, 1e12)) return 'drop.' + f;
    return null;
  }
  if (e.k === 'beat') {
    if (!onlyKeys(e, ['k', 'up', 'open'])) return 'beat.keys';
    if (!isInt(e.up, 0, 1e10) || !isInt(e.open, 0, 1e6)) return 'beat.counts';
    return null;
  }
  if (e.k === 'start') {
    if (!onlyKeys(e, ['k', 'lan', 'wan'])) return 'start.keys';
    for (const f of ['lan', 'wan']) {
      if (!Array.isArray(e[f]) || e[f].length > 16 || !e[f].every((p) => isInt(p, 1, 65535))) return 'start.' + f;
    }
    return null;
  }
  return 'kind';
}
