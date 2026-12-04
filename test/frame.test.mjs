import test from 'node:test';
import assert from 'node:assert/strict';
import { encode, decode, MAX_LINE } from '../lib/frame.mjs';
import { Intake, Splitter } from '../collector/intake.mjs';

const key = Buffer.alloc(32, 7);
const other = Buffer.alloc(32, 8);
const run = '0123456789abcdef';
const hit = { k: 'hit', role: 'wan', svc: 'telnet', ip: '1.2.3.4', rport: 5555, lport: 2323, ms: 120, n: 30, creds: [{ u: 'root', p: 'admin' }] };
const msg = (seq, ev = hit) => ({ v: 1, run, seq, t: 1.8e12, ev });

test('a signed line decodes back to the same message', () => {
  const line = encode(key, msg(0));
  assert.ok(line.endsWith('\n') && line.length <= MAX_LINE);
  const r = decode(key, line.slice(0, -1));
  assert.ok(r.ok);
  assert.deepEqual(r.msg, msg(0));
});

test('wrong key, tampered body and junk are rejected', () => {
  const line = encode(key, msg(0)).slice(0, -1);
  assert.equal(decode(other, line).why, 'mac');
  assert.equal(decode(key, line.replace('root', 'toor')).why, 'mac');
  assert.equal(decode(key, 'hello').why, 'format');
  assert.equal(decode(key, 'x'.repeat(MAX_LINE + 1)).why, 'size');
  assert.equal(decode(key, line + '\x1b').why, 'format');
});

test('validly signed but off-schema messages are rejected', () => {
  const bad = [
    { ...hit, extra: 1 },
    { ...hit, role: 'root' },
    { ...hit, svc: 'shell' },
    { ...hit, ip: '1.2.3.4; rm -rf /' },
    { ...hit, rport: 70000 },
    { ...hit, data: 'x'.repeat(300) },
    { ...hit, creds: [{ u: 'a', p: 'b', cmd: 'ls' }] },
    { ...hit, creds: [{ u: 'a', p: 'b' }, { u: 'a', p: 'b' }, { u: 'a', p: 'b' }, { u: 'a', p: 'b' }] },
    { ...hit, muted: 1 },
    { ...hit, muted: false },
    { k: 'exec', cmd: 'ls' },
    { k: 'drop', conns: -1, events: 0, lost: 0 },
    { k: 'start', lan: ['21'], wan: [] },
  ];
  for (const ev of bad) {
    const r = decode(key, encode(key, msg(0, ev)).slice(0, -1));
    assert.ok(!r.ok && r.why.startsWith('schema'), JSON.stringify(ev));
  }
  // Non-ASCII never even gets encoded.
  assert.equal(encode(key, msg(0, { ...hit, data: 'é' })), null);
});

test('Splitter rebuilds lines across chunks and drops over-long ones', () => {
  const s = new Splitter(10);
  assert.deepEqual(s.feed(Buffer.from('abc')), []);
  assert.deepEqual(s.feed(Buffer.from('def\nxyz\n')), ['abcdef', 'xyz']);
  assert.deepEqual(s.feed(Buffer.from('0123456789ABC')), []);
  assert.deepEqual(s.feed(Buffer.from('tail\nok\n')), ['ok']);
  assert.equal(s.overlong, 1);
});

test('Intake accepts in order, counts gaps, rejects replays and forgeries', () => {
  const i = new Intake(key);
  const lines = [0, 1, 3, 3, 2].map((n) => encode(key, msg(n))).join('');
  const forged = encode(other, msg(9));
  const got = i.feed(Buffer.from(lines + forged + 'garbage\n'));
  assert.deepEqual(got.map((m) => m.seq), [0, 1, 3]);
  assert.equal(i.gaps, 1);
  assert.deepEqual(i.rejected, { replay: 2, mac: 1, format: 1 });
});

test('a new sensor run restarts the sequence', () => {
  const i = new Intake(key);
  i.feed(Buffer.from(encode(key, msg(5))));
  const fresh = { v: 1, run: 'fedcba9876543210', seq: 0, t: 1.8e12, ev: hit };
  assert.equal(i.feed(Buffer.from(encode(key, fresh))).length, 1);
  assert.equal(i.gaps, 0);
});
