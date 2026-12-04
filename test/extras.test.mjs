import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { Readable } from 'node:stream';
import { Health } from '../collector/health.mjs';
import { Devices, parseArp, parseRoute, subnetHosts, randomMac } from '../collector/devices.mjs';
import * as geo from '../collector/geo.mjs';
import { Store, dayKey } from '../collector/store.mjs';
import { summarize, digestText } from '../collector/digest.mjs';
import { encode, decode } from '../lib/frame.mjs';

const MIN = 60000, HOUR = 60 * MIN;

test('heartbeat passes the frame check', () => {
  const key = Buffer.alloc(32, 1);
  const line = encode(key, { v: 1, run: '0123456789abcdef', seq: 0, t: 1.8e12, ev: { k: 'beat', up: 300, open: 2 } });
  assert.ok(decode(key, line.slice(0, -1)).ok);
  const bad = encode(key, { v: 1, run: '0123456789abcdef', seq: 0, t: 1.8e12, ev: { k: 'beat', up: 300, open: 2, cmd: 'x' } });
  assert.ok(!decode(key, bad.slice(0, -1)).ok);
});

test('health: silence is only judged once heartbeats exist, and recovery is noted', () => {
  const h = new Health({}, 0);
  assert.deepEqual(h.tick(60 * MIN), [], 'old sensor without heartbeats: no false alarm');
  h.onMessage({ k: 'beat', up: 1, open: 0 }, 61 * MIN);
  assert.deepEqual(h.tick(70 * MIN), []);
  const [warn] = h.tick(77 * MIN);
  assert.match(warn, /no message from the sensor for 15 minutes/);
  assert.deepEqual(h.tick(80 * MIN), [], 'warned once');
  const [back] = h.onMessage({ k: 'beat', up: 1, open: 0 }, 90 * MIN);
  assert.match(back, /sending again \(it was silent for 29 minutes\)/);
});

test('health: pipe losses and bad lines are reported at most every 6 hours', () => {
  const T = 1.8e12;
  const h = new Health({ beats: true }, T);
  h.onMessage({ k: 'drop', conns: 0, events: 0, lost: 7 }, T + 1);
  h.onRejected('mac', 2);
  const out = h.tick(T + 2);
  assert.equal(out.length, 2);
  assert.match(out[0], /dropped 7 lines/);
  assert.match(out[1], /2 lines on the pipe failed the checks \(mac 2\)\. Something other than the sensor/);
  h.onRejected('schema', 1);
  const beat = { k: 'beat', up: 1, open: 0 };
  h.onMessage(beat, T + HOUR);
  assert.deepEqual(h.tick(T + HOUR), []);
  h.onMessage(beat, T + 7 * HOUR);
  assert.equal(h.tick(T + 7 * HOUR).length, 1);
});

test('health: internet quiet only counts real internet hits', () => {
  const h = new Health({}, 0);
  h.onMessage({ k: 'hit', role: 'wan', ip: '192.168.1.9' }, 0);
  assert.equal(h.state().lastWanAt, null, 'a LAN test of the trap does not count');
  h.onMessage({ k: 'hit', role: 'wan', ip: '45.1.2.3' }, HOUR);
  assert.deepEqual(h.tick(20 * HOUR), []);
  assert.match(h.tick(26 * HOUR)[0], /no internet hits for 24 hours/);
  assert.deepEqual(h.tick(30 * HOUR), []);
});

const ARP = `IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         aa:bb:cc:00:00:01     *        wlan0
192.168.1.9      0x1         0x2         10:20:30:40:50:60     *        wlan0
192.168.1.50     0x1         0x0         00:00:00:00:00:00     *        wlan0
192.168.1.77     0x1         0x2         DA:11:22:33:44:55     *        wlan0
`;

test('ARP and route parsing', () => {
  assert.deepEqual(parseArp(ARP).map((e) => e.ip), ['192.168.1.1', '192.168.1.9', '192.168.1.77']);
  assert.equal(parseArp(ARP)[2].mac, 'da:11:22:33:44:55');
  const route = 'Iface\tDestination\tGateway \tFlags\nwlan0\t0001A8C0\t00000000\t0001\nwlan0\t00000000\t0101A8C0\t0003\n';
  assert.deepEqual(parseRoute(route), { iface: 'wlan0', gateway: '192.168.1.1' });
  const hosts = subnetHosts('192.168.1.13', '255.255.255.0');
  assert.equal(hosts.length, 253);
  assert.ok(!hosts.includes('192.168.1.13') && hosts.includes('192.168.1.1') && hosts.includes('192.168.1.254'));
  assert.equal(subnetHosts('10.0.0.5', '255.0.0.0'), null, 'too big to sweep');
  assert.ok(randomMac('da:11:22:33:44:55') && !randomMac('10:20:30:40:50:60'));
});

test('devices: learn quietly for 24 h, then alert on new ones once', () => {
  const d = new Devices({}, 0);
  const seen = parseArp(ARP);
  assert.deepEqual(d.observe(seen, MIN, '192.168.1.1'), []);
  const after = d.observe(seen, 25 * HOUR, '192.168.1.1');
  assert.equal(after.length, 1);
  assert.match(after[0], /learned 3 devices/);
  const fresh = [...seen, { ip: '192.168.1.66', mac: '22:33:44:55:66:77', dev: 'wlan0' }];
  const [alert] = d.observe(fresh, 26 * HOUR, '192.168.1.1');
  assert.match(alert, /New device on your network:\*\* `22:33:44:55:66:77` at `192\.168\.1\.66` \(private\/random MAC/);
  assert.deepEqual(d.observe(fresh, 27 * HOUR, '192.168.1.1'), [], 'only once');
});

test('devices: router MAC change is a warning', () => {
  const d = new Devices({}, 0);
  d.observe(parseArp(ARP), MIN, '192.168.1.1');
  const spoof = [{ ip: '192.168.1.1', mac: '10:20:30:40:50:60', dev: 'wlan0' }];
  const out = d.observe(spoof, 2 * MIN, '192.168.1.1');
  assert.ok(out.some((m) => /router \(`192\.168\.1\.1`\) answered from a different MAC/.test(m)));
});

const CSV = ['1.0.0.0,1.0.0.255,AU', '8.8.8.0,8.8.8.255,US', '::,::ff,ZZ', '5.0.0.0,5.255.255.255,DE', 'garbage'].join('\n');

test('geo: builds a table from CSV, looks up, saves and loads', async () => {
  const t = await geo.buildTable(CSV.split('\n'));
  assert.equal(t.starts.length, 3);
  assert.equal(geo.lookupIn(t, '8.8.8.8'), 'US');
  assert.equal(geo.lookupIn(t, '5.1.2.3'), 'DE');
  assert.equal(geo.lookupIn(t, '1.0.1.0'), null);
  assert.equal(geo.lookupIn(t, '999.1.1.1'), null);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hp-geo-'));
  try {
    geo.save(dir, t, { month: '2026-12' });
    const g = geo.load(dir);
    assert.equal(g.lookup('1.0.0.7'), 'AU');
    assert.equal(g.meta.month, '2026-12');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('geo: monthly update downloads the gzip once and falls back to last month', async () => {
  const big = Array.from({ length: 1500 }, (_, i) => `10.${i >> 8}.${i & 255}.0,10.${i >> 8}.${i & 255}.255,NL`).join('\n');
  const asks = [];
  const fake = async (url) => {
    asks.push(url);
    if (url.includes('2026-12')) return { ok: false, status: 404 };
    return { ok: true, body: Readable.toWeb(Readable.from([zlib.gzipSync(big)])) };
  };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hp-geo-'));
  try {
    const now = Date.UTC(2026, 11, 1, 1);
    assert.ok(await geo.update(dir, now, fake));
    assert.equal(asks.length, 2);
    assert.ok(asks[0].endsWith('/dbip-country-lite-2026-12.csv.gz') && asks[1].endsWith('/dbip-country-lite-2026-11.csv.gz'));
    assert.equal(geo.load(dir).lookup('10.0.5.9'), 'NL');
    // Next day: only the still-missing current month is tried, last month's table is kept.
    asks.length = 0;
    assert.equal(await geo.update(dir, now + 86400000, fake), true);
    assert.equal(asks.length, 1);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('digest shows countries and credits DB-IP', () => {
  const rec = (ev) => JSON.stringify({ at: 1, ev });
  const text = [
    rec({ k: 'hit', role: 'wan', svc: 'ssh', ip: '8.8.8.8' }),
    rec({ k: 'hit', role: 'wan', svc: 'ssh', ip: '8.8.8.9' }),
    rec({ k: 'hit', role: 'wan', svc: 'ssh', ip: '5.1.1.1' }),
  ].join('\n');
  const table = { lookup: (ip) => (ip.startsWith('8.') ? 'US' : 'DE') };
  const msg = digestText('d', summarize(text), { geo: table });
  assert.match(msg, /`8\.8\.8\.8` \(US\) 1/);
  assert.match(msg, /Top countries: US 2, DE 1/);
  assert.match(msg, /IP Geolocation by DB-IP <https:\/\/db-ip\.com>/);
  assert.doesNotMatch(digestText('d', summarize(text)), /DB-IP/);
});

test('store gzips finished days and still reads them', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hp-'));
  try {
    const s = new Store(dir);
    const now = Date.now();
    const old = dayKey(now - 3 * 86400000), yest = dayKey(now - 86400000);
    fs.writeFileSync(path.join(dir, `${old}.jsonl`), '{"a":1}\n'.repeat(1000));
    fs.writeFileSync(path.join(dir, `${yest}.jsonl`), '{"b":1}\n');
    s.compress(now);
    assert.ok(fs.existsSync(path.join(dir, `${old}.jsonl.gz`)) && !fs.existsSync(path.join(dir, `${old}.jsonl`)));
    assert.ok(fs.existsSync(path.join(dir, `${yest}.jsonl`)), 'yesterday stays plain until its digest');
    assert.ok(fs.statSync(path.join(dir, `${old}.jsonl.gz`)).size < 200);
    assert.equal(s.read(old), '{"a":1}\n'.repeat(1000));
    fs.writeFileSync(path.join(dir, `${old}.jsonl`), '{"late":1}\n');
    assert.ok(s.read(old).endsWith('{"late":1}\n'), 'late lines are joined');
    s.compress(now);
    assert.ok(s.read(old).endsWith('{"late":1}\n'));
    fs.writeFileSync(path.join(dir, '2000-01-01.jsonl.gz'), '');
    s.prune(now);
    assert.ok(!fs.existsSync(path.join(dir, '2000-01-01.jsonl.gz')));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
