import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { AlertPolicy, hitLine } from '../collector/alerts.mjs';
import { summarize, digestText } from '../collector/digest.mjs';
import { Store, dayKey } from '../collector/store.mjs';
import { logHash, dayRecord, addDay, lastDays, weeklyText } from '../collector/history.mjs';
import { code, payload, post, readWebhook } from '../lib/discord.mjs';

const lanHit = (ip, port = 445, extra = {}) => ({ k: 'hit', role: 'lan', svc: 'smb', ip, rport: 1, lport: port, ms: 5, n: 0, ...extra });

test('attacker text cannot break out of inline code or ping anyone', () => {
  assert.equal(code('a`b`c'), "`a'b'c`");
  assert.equal(code(''), '` `');
  const line = hitLine(lanHit('192.168.1.9', 23, { svc: 'telnet', creds: [{ u: '@everyone', p: '```x' }] }), 0);
  assert.ok(line.includes("`@everyone / '''x`"));
  const p = payload('x'.repeat(5000));
  assert.deepEqual(p.allowed_mentions, { parse: [] });
  assert.equal(p.flags, 4);
  assert.ok(p.content.length <= 1990);
});

test('first LAN hit alerts at once, repeats fold into one follow-up', () => {
  const a = new AlertPolicy({ cooldownMs: 1000, perHour: 30 });
  assert.equal(a.onHit(lanHit('192.168.1.9'), 0).length, 1);
  assert.equal(a.onHit(lanHit('192.168.1.9', 21), 100).length, 0);
  assert.equal(a.onHit(lanHit('192.168.1.9', 3389), 200).length, 0);
  assert.equal(a.tick(500).length, 0);
  const [follow] = a.tick(1500);
  assert.match(follow, /2 more hits on ports 21, 3389/);
  assert.equal(a.onHit(lanHit('192.168.1.7'), 0, ['192.168.1.7']).length, 0, 'ignored address');
});

test('hourly cap sends one notice then stays quiet', () => {
  const a = new AlertPolicy({ cooldownMs: 1, perHour: 2 });
  const out = [];
  for (let i = 0; i < 5; i++) out.push(...a.onHit(lanHit(`192.168.1.${i + 10}`), 1000 + i));
  assert.equal(out.length, 3);
  assert.match(out[2], /limit reached/);
  assert.equal(a.onHit(lanHit('192.168.1.99'), 3600000 + 2000).length, 1, 'cap resets after an hour');
});

test('digest counts the day', () => {
  const rec = (ev) => JSON.stringify({ at: 1, ev });
  const text = [
    rec({ k: 'start', lan: [21], wan: [2222] }),
    rec({ k: 'hit', role: 'wan', svc: 'telnet', ip: '1.1.1.1', creds: [{ u: 'root', p: 'root' }, { u: 'root', p: '1234' }] }),
    rec({ k: 'hit', role: 'wan', svc: 'telnet', ip: '1.1.1.1', creds: [{ u: 'root', p: 'root' }] }),
    rec({ k: 'hit', role: 'wan', svc: 'ssh', ip: '2.2.2.2', ident: 'SSH-2.0-Go' }),
    rec(lanHit('192.168.1.9')),
    rec({ k: 'drop', conns: 4, events: 2, lost: 0 }),
    'not json',
  ].join('\n');
  const s = summarize(text);
  assert.equal(s.wan, 3);
  assert.equal(s.wanIps.size, 2);
  assert.equal(s.creds.get('root / root'), 2);
  assert.equal(s.lan, 1);
  assert.equal(s.badLines, 1);
  const msg = digestText('2026-12-04', s, { skipped: 0 });
  assert.match(msg, /3 connections from 2 addresses \(telnet 2, ssh 1\)/);
  assert.match(msg, /`root \/ root` 2/);
  assert.match(msg, /4 connections refused/);
  assert.match(digestText('d', summarize('')), /no connections/);
});

test('history: day records, log fingerprint, weekly report', () => {
  const rec = (ev) => JSON.stringify({ at: 1, ev });
  const day = (ident) => [
    rec({ k: 'hit', role: 'wan', svc: 'telnet', ip: '1.1.1.1', creds: [{ u: 'root', p: 'root' }, { u: 'root', p: '1234' }] }),
    rec({ k: 'hit', role: 'wan', svc: 'ssh', ip: '2.2.2.2', ident }),
    rec(lanHit('192.168.1.9')),
  ].join('\n');
  const text = day('SSH-2.0-Go');
  const s = summarize(text);
  assert.equal(s.users.get('root'), 2);
  assert.equal(s.passwords.get('1234'), 1);
  const h = logHash(text);
  assert.match(h, /^[0-9a-f]{64}$/);
  assert.notEqual(logHash(text + ' '), h, 'any edit changes the fingerprint');
  assert.ok(digestText('d', s, { hash: h }).includes(`Log fingerprint (SHA-256): \`${h}\``));

  const lookup = (ip) => (ip === '1.1.1.1' ? 'AU' : 'US');
  let hist = {};
  for (const d of lastDays('2026-12-06', 14)) hist = addDay(hist, d, dayRecord(summarize(day('SSH-2.0-Go')), { lookup, hash: h }));
  hist = addDay(hist, '2026-12-06', dayRecord(summarize(day('SSH-2.0-libssh_0.11')), { lookup }));
  assert.equal(Object.keys(hist.days).length, 14);
  assert.equal(Object.keys(addDay(hist, '2026-12-07', dayRecord(null), 3).days).length, 3, 'keeps at most `keep` days');
  assert.deepEqual(dayRecord(null), { wan: 0, lan: 0, ips: 0 });
  assert.deepEqual(lastDays('2026-03-02', 3), ['2026-02-28', '2026-03-01', '2026-03-02']);

  const w = weeklyText(hist, '2026-12-06');
  assert.match(w, /^\*\*Honeypot week 2026-11-30 to 2026-12-06\*\*\n/);
  assert.match(w, /Internet trap: 14 connections \(week before 14, \+0%\)/);
  assert.match(w, /Top usernames: `root` 14/);
  assert.match(w, /Top countries: AU 7, US 7/);
  assert.match(w, /New SSH clients: `SSH-2\.0-libssh_0\.11` 1/);
  assert.ok(!/New SSH clients:.*SSH-2\.0-Go/.test(w), 'seen in earlier weeks: not new');
  assert.match(w, /LAN tripwire: 7 hits/);
  assert.match(w, /DB-IP/);
  assert.equal(weeklyText({}, '2026-12-06'), null);
  assert.match(weeklyText({ days: { '2026-12-06': dayRecord(null) } }, '2026-12-06'), /\(1 of 7 days recorded\)\nInternet trap: no connections/);
});

test('store batches per day, caps size and prunes old files', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hp-'));
  try {
    const s = new Store(dir, { dayCapBytes: 60, keepDays: 30 });
    const now = Date.now();
    s.add({ a: 'x'.repeat(10) }, now);
    s.add({ a: 'y'.repeat(10) }, now);
    s.add({ a: 'z'.repeat(40) }, now);
    s.flush();
    const text = s.read(dayKey(now));
    assert.equal(text.split('\n').filter(Boolean).length, 2);
    assert.equal(s.skippedOn(dayKey(now)), 1);
    fs.writeFileSync(path.join(dir, '2000-01-01.jsonl'), '');
    s.prune(now);
    assert.ok(!fs.existsSync(path.join(dir, '2000-01-01.jsonl')));
    assert.ok(fs.existsSync(path.join(dir, `${dayKey(now)}.jsonl`)));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('webhook must be a discord.com webhook; post sends the safe payload', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hp-'));
  try {
    const f = path.join(dir, 'd.json');
    fs.writeFileSync(f, JSON.stringify({ webhook: 'https://evil.example/api/webhooks/1/x' }));
    assert.equal(readWebhook(f), null);
    const good = 'https://discord.com/api/webhooks/123456789/' + 'a'.repeat(30);
    fs.writeFileSync(f, JSON.stringify({ webhook: good }));
    assert.equal(readWebhook(f), good);
    let sent;
    const ok = await post(good, 'hi @everyone', async (url, init) => { sent = JSON.parse(init.body); return { ok: true }; });
    assert.ok(ok);
    assert.deepEqual(sent.allowed_mentions, { parse: [] });
    assert.equal(await post('https://evil.example/', 'x', async () => { throw new Error('must not be called'); }), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
