// The root Pi watch and the private extra ports.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { LAN_PORTS, WAN_PORTS, EXTRA_POOL, MAX_EXTRA, parseExtraPorts, pickExtraPorts } from '../lib/config.mjs';
import { makeHoney } from '../watch/make-honey.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (...p) => fs.readFileSync(path.join(ROOT, ...p), 'utf8');
const lines = (s) => s.split('\n');

test('extra ports: only valid, new, known-service ports pass', () => {
  assert.deepEqual(parseExtraPorts('[{"port":8000,"svc":"http"},{"port":31337,"svc":"redis"}]'),
    [{ port: 8000, svc: 'http' }, { port: 31337, svc: 'redis' }]);
  assert.deepEqual(parseExtraPorts('[]'), []);
  for (const bad of [
    '{}', 'nope', '[{"port":21,"svc":"ftp"}]', '[{"port":2222,"svc":"http"}]', '[{"port":22,"svc":"http"}]',
    '[{"port":8000,"svc":"ssh"}]', '[{"port":8000,"svc":"gopher"}]', '[{"port":0,"svc":"http"}]',
    '[{"port":70000,"svc":"http"}]', '[{"port":8000,"svc":"http"},{"port":8000,"svc":"ftp"}]',
    '[{"port":8000,"svc":"http","x":1}]', JSON.stringify(Array.from({ length: MAX_EXTRA + 1 }, (_, i) => ({ port: 40000 + i, svc: 'http' }))),
  ]) assert.throws(() => parseExtraPorts(bad), bad);
});

test('extra ports: two pool ports and one random high port, all free', () => {
  let seed = 7;
  const rand = (n) => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed % n; };
  const base = new Set([...LAN_PORTS, ...WAN_PORTS].map((p) => p.port));
  for (let i = 0; i < 200; i++) {
    const busy = [8000, 8081, 8777];
    const got = pickExtraPorts(busy, rand);
    assert.equal(got.length, 3);
    assert.equal(got.filter((p) => EXTRA_POOL.some((q) => q.port === p.port)).length, 2);
    for (const p of got) assert.ok(!busy.includes(p.port) && !base.has(p.port) && p.port !== 22, String(p.port));
    assert.ok(got[2].port > 10000 && got[2].port < 49152);
    assert.doesNotThrow(() => parseExtraPorts(JSON.stringify(got)));
  }
  assert.ok(EXTRA_POOL.every((p) => !base.has(p.port)), 'pool must not repeat a public port');
});

test('the sensor binds its extra ports only through the credential and the drop-in', () => {
  const unit = read('pi', 'honeypot-sensor.service');
  assert.ok(lines(unit).includes('LoadCredential=ports:/etc/honeypot/extra-ports.json'));
  const sh = read('pi', 'install-root.sh');
  assert.match(sh, /honeypot-sensor\.service\.d\/extra-ports\.conf/);
  assert.match(sh, /SocketBindAllow=tcp:\$p/);
  assert.match(sh, /chmod 0600 "\$EXTRA"/, 'the private list is root-only');
  assert.match(read('sensor', 'sensor.mjs'), /\+ \$\{lan\.length - LAN_PORTS\.length\} private/, 'the log gives a count, not the ports');
});

test('the root Pi watch unit keeps its box', () => {
  const unit = lines(read('pi', 'root', 'honeypot-watch.service'));
  for (const l of [
    'ExecStart=/usr/bin/node /opt/honeypot/watch/watch.mjs', 'NoNewPrivileges=yes', 'ProtectSystem=strict',
    'CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE CAP_SETUID CAP_SETGID', 'StateDirectoryMode=0700',
    'RuntimeDirectoryMode=0755', 'UMask=0077', 'SystemCallFilter=@system-service', 'MemoryMax=160M',
  ]) assert.ok(unit.includes(l), `missing ${l}`);
  assert.ok(!unit.some((l) => /^ExecStart=.*%h|^ExecStart=.*\/home\//.test(l)), 'root must never run code from the home folder');
  assert.ok(!unit.some((l) => /CAP_DAC_OVERRIDE|CAP_SYS_ADMIN|CAP_NET_ADMIN/.test(l)));
});

test('the Pi watch hides its honey list and writes in the home folder only as the user', () => {
  const src = read('watch', 'watch.mjs');
  assert.match(src, /'--fromfile', HONEY_LIST/);
  assert.ok(!/'inotifywait',[^\n]*\.\.\.honey/.test(src), 'no honey paths on the inotifywait command line');
  assert.match(src, /uid: OWNER\.uid, gid: OWNER\.gid/, 'honey files are made by a child running as the user');
  assert.ok(!/writeFileSync\([^)]*honeyContent/.test(src), 'the watch itself never writes honey content');
  assert.ok(!/console\.(error|log)\([^)]*\$\{rel\}/.test(src), 'no honey paths in the journal');
  const status = read('tools', 'status.mjs');
  assert.ok(!/read\('watch\.json'\)|\.honey\.map/.test(status), 'status shows a count, never the honey names');
});

test('make-honey creates missing files, never follows or replaces anything', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'honey-'));
  try {
    fs.writeFileSync(path.join(home, 'real.txt'), 'mine');
    const r = makeHoney(home, ['a/b/key.pem', 'real.txt', '../escape', 'notes/tokens.txt']);
    assert.deepEqual(r.made, ['a/b/key.pem', 'notes/tokens.txt']);
    assert.deepEqual(r.failed, ['../escape']);
    assert.equal(fs.readFileSync(path.join(home, 'real.txt'), 'utf8'), 'mine');
    assert.match(fs.readFileSync(path.join(home, 'a/b/key.pem'), 'utf8'), /BEGIN OPENSSH PRIVATE KEY/);
    let linked = false;
    try { fs.symlinkSync(path.join(home, 'real.txt'), path.join(home, 'dangling-link')); linked = true; } catch {}
    if (linked) {
      fs.rmSync(path.join(home, 'real.txt'));
      assert.deepEqual(makeHoney(home, ['dangling-link']).made, [], 'a dangling symlink is not written through');
      assert.ok(!fs.existsSync(path.join(home, 'real.txt')));
    }
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});

test('root steps never trust the user folder', () => {
  const sh = read('pi', 'install-root.sh');
  assert.match(sh, /as_owner\(\) \{ setpriv --reuid="\$OWNER"/);
  assert.ok(!/cat "\$DATA\/[^"]*"/.test(sh.replace(/as_owner cat "\$DATA\/[^"]*"/g, '')), 'data/ is read as the user only');
  assert.ok(!/rm -f "\$DATA/.test(sh.replace(/as_owner rm -f "\$DATA/g, '')), 'data/ is changed as the user only');
  if (!fs.existsSync(path.join(ROOT, 'background'))) return; // the Pi gets no Windows scripts
  const vs = read('background', 'verified-sudo.ps1');
  assert.match(vs, /REFUSED: the code on the Pi is not the code on this PC/);
  assert.match(vs, /REFUSED: links or special files/);
  assert.match(vs, /mkdir -m 700 "\$S"/);
  for (const f of ['root.ps1', 'ssh-harden.ps1']) {
    const ps = read('background', f);
    assert.match(ps, /Get-VerifiedSudo/, f);
    assert.ok(!/sudo bash \$/.test(ps), `${f} must not run a script from the user folder with sudo`);
  }
});
