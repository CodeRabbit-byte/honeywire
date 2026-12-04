import test from 'node:test';
import assert from 'node:assert/strict';
import { clean, PRINTABLE } from '../lib/text.mjs';
import { LineReader } from '../lib/telnet.mjs';
import { isLan, plainIp } from '../lib/net.mjs';
import { Limiter } from '../lib/limits.mjs';

test('clean keeps printable ASCII and escapes everything else', () => {
  assert.equal(clean(Buffer.from('root'), 50), 'root');
  assert.equal(clean(Buffer.from([0x1b, 0x5b, 0x32, 0x4a]), 50), '\\x1b[2J');
  assert.equal(clean(Buffer.from('a\\b'), 50), 'a\\\\b');
  assert.equal(clean(Buffer.from('é\n'), 50), '\\xc3\\xa9\\x0a');
  assert.ok(PRINTABLE.test(clean(Buffer.from(Array.from({ length: 256 }, (_, i) => i)), 5000)));
});

test('clean never splits an escape and respects the limit', () => {
  const out = clean(Buffer.from([0x41, 0x00, 0x00]), 6);
  assert.equal(out, 'A\\x00');
  assert.ok(clean(Buffer.alloc(1000, 0xff), 100).length <= 100);
});

test('LineReader drops telnet negotiation and splits lines', () => {
  const r = new LineReader(64);
  const bytes = Buffer.from([255, 251, 1, 255, 250, 24, 0, 1, 2, 255, 240, ...Buffer.from('admin\r\n'), ...Buffer.from('pass\r\0'), ...Buffer.from('x')]);
  const lines = r.feed(bytes).map(String);
  assert.deepEqual(lines, ['admin', 'pass']);
  assert.deepEqual(r.feed(Buffer.from('y\n')).map(String), ['xy']);
});

test('LineReader keeps an escaped 255 and caps line length', () => {
  const r = new LineReader(4);
  assert.deepEqual(r.feed(Buffer.from([0x61, 255, 255, 10])), [Buffer.from([0x61, 255])]);
  assert.deepEqual(r.feed(Buffer.from('abcdefgh\n')).map(String), ['abcd']);
});

test('LineReader handles CR LF split across chunks', () => {
  const r = new LineReader(64);
  assert.deepEqual(r.feed(Buffer.from('one\r')).map(String), ['one']);
  assert.deepEqual(r.feed(Buffer.from('\ntwo\n')).map(String), ['two']);
});

test('isLan', () => {
  for (const ip of ['192.168.1.13', '10.1.2.3', '172.16.0.1', '172.31.255.255', '127.0.0.1', '169.254.1.1', '::1', 'fe80::1', 'fd00::5', '::ffff:192.168.1.5']) assert.ok(isLan(ip), ip);
  for (const ip of ['8.8.8.8', '172.32.0.1', '192.169.0.1', '2406:3003::1', '::ffff:1.2.3.4', 'garbage', '']) assert.ok(!isLan(ip), ip);
  assert.equal(plainIp('::ffff:1.2.3.4'), '1.2.3.4');
});

test('Limiter caps connections per address and in total', () => {
  const l = new Limiter({ maxConns: 3, maxPerIp: 2, eventsPerIpPerMin: 2 });
  assert.ok(l.admit('a')); assert.ok(l.admit('a')); assert.ok(!l.admit('a'));
  assert.ok(l.admit('b')); assert.ok(!l.admit('c'));
  l.release('a'); assert.ok(l.admit('c'));
  assert.deepEqual(l.takeCounts(), { conns: 2, events: 0 });
});

test('Limiter event budget: full, then muted, then dropped; refills over time', () => {
  const l = new Limiter({ maxConns: 9, maxPerIp: 9, eventsPerIpPerMin: 2, mutedFactor: 2 });
  assert.equal(l.allowEvent('a', 0), 'full');
  assert.equal(l.allowEvent('a', 0), 'full');
  // Budget spent: next ones are logged-but-muted down to -(rate*mutedFactor) = -4.
  assert.equal(l.allowEvent('a', 0), 'muted');
  assert.equal(l.allowEvent('a', 0), 'muted');
  assert.equal(l.allowEvent('a', 0), 'muted');
  assert.equal(l.allowEvent('a', 0), 'muted');
  // Past the hard ceiling: dropped and counted.
  assert.equal(l.allowEvent('a', 0), 'drop');
  assert.equal(l.takeCounts().events, 1);
  // Tokens refill with time: after 30 s (rate 2/min => +1 token) it is allowed again.
  assert.equal(l.allowEvent('a', 150000), 'full');
  l.sweep(10 * 60000);
  assert.equal(l.buckets.size, 0);
});
