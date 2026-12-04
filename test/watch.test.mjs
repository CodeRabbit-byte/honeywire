import test from 'node:test';
import assert from 'node:assert/strict';
import {
  parseAuth, parseListen, listenKey, diffFiles, parseAptHistory, parseUpgradable, HELD, validIpv4,
  HONEY_DEFAULTS, validHoneyPath, honeyContent, parseInotify, recentProcs, honeyLine,
} from '../watch/checks.mjs';
import { buildCsv, bulkReport, BULK_URL } from '../collector/abuse.mjs';
import { canaryHit, canaryLine } from '../collector/alerts.mjs';

test('sshd and sudo journal lines', () => {
  assert.deepEqual(parseAuth('sshd-session', 'Accepted publickey for alice from 192.168.1.9 port 27500 ssh2: ED25519 SHA256:x'),
    { k: 'ssh-ok', method: 'publickey', user: 'alice', ip: '192.168.1.9' });
  assert.deepEqual(parseAuth('sshd', 'Failed password for invalid user admin from 192.168.1.50 port 4000 ssh2'),
    { k: 'ssh-fail', user: 'admin', ip: '192.168.1.50' });
  assert.deepEqual(parseAuth('sshd-session', 'Invalid user oracle from 10.0.0.2 port 51000'), { k: 'ssh-fail', user: 'oracle', ip: '10.0.0.2' });
  assert.deepEqual(parseAuth('sudo', '   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/bash honeypot/pi/install-root.sh'),
    { k: 'sudo', user: 'alice', cmd: '/usr/bin/bash honeypot/pi/install-root.sh' });
  assert.deepEqual(parseAuth('sudo', 'alice : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/ls'),
    { k: 'sudo-fail', user: 'alice', n: 3 });
  assert.equal(parseAuth('sudo', 'pam_unix(sudo:session): session opened for user root'), null);
  assert.equal(parseAuth('sshd', ['not', 'a', 'string']), null);
  assert.equal(parseAuth('cron', 'Accepted publickey for x from 1.2.3.4 port 1'), null);
});

const TCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1111 1 0
   1: 0100007F:A000 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 2222 1 0
   2: 0D00A8C0:0016 0900A8C0:6B6C 01 00000000:00000000 02:000A0000 00000000     0        0 3333 4 0
   3: 0100007F:0CEB 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 4444 1 0
`;
const TCP6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5555 1 0
   1: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 6666 1 0
`;

test('listening sockets from /proc/net/tcp and tcp6', () => {
  const v4 = parseListen(TCP);
  assert.deepEqual(v4.map((l) => `${l.addr}:${l.port}`), ['0.0.0.0:22', '127.0.0.1:40960', '127.0.0.1:3307']);
  assert.equal(v4[0].inode, '1111');
  assert.deepEqual(v4.map(listenKey), ['0.0.0.0:22', null, '127.0.0.1:3307'], 'ephemeral loopback (test servers) ignored');
  const v6 = parseListen(TCP6, true);
  assert.deepEqual(v6.map((l) => `${l.addr}:${l.port}`), ['::22', '::1:80'].map((s, i) => (i === 0 ? ':::22' : '::1:80')));
});

test('file changes', () => {
  assert.deepEqual(diffFiles({ a: '1', b: '2', c: '3' }, { a: '1', b: 'X', d: '4' }), [
    { p: 'b', what: 'changed' }, { p: 'd', what: 'new' }, { p: 'c', what: 'removed' },
  ]);
  assert.deepEqual(diffFiles({ a: '1' }, { a: '1' }), []);
});

test('apt history and held kernel/firmware updates', () => {
  const log = `Start-Date: 2026-12-05  06:25:01
Commandline: /usr/bin/unattended-upgrade
Upgrade: openssl:arm64 (3.5.1-1, 3.5.1-1+deb13u1), libssl3t64:arm64 (3.5.1-1, 3.5.1-1+deb13u1)
End-Date: 2026-12-05  06:25:20

Start-Date: 2026-12-05  09:00:00
Commandline: apt-get install -y -qq unattended-upgrades
Install: unattended-upgrades:all (2.12)
End-Date: 2026-12-05  09:00:10
`;
  const b = parseAptHistory(log);
  assert.equal(b.length, 2);
  assert.deepEqual(b[0].upgraded, ['openssl 3.5.1-1 -> 3.5.1-1+deb13u1', 'libssl3t64 3.5.1-1 -> 3.5.1-1+deb13u1']);
  assert.match(b[0].cmd, /unattended-upgrade/);
  assert.deepEqual(b[1].installed, ['unattended-upgrades 2.12']);
  const up = parseUpgradable(`Listing...
linux-image-rpi-2712/stable 1:6.18.30-1+rpt1 arm64 [upgradable from: 1:6.18.29-1+rpt1]
curl/stable-security 8.14.1-2+deb13u2 arm64 [upgradable from: 8.14.1-2+deb13u1]
rpi-eeprom/stable 28.9-1 arm64 [upgradable from: 28.8-1]`);
  assert.deepEqual(up.filter((p) => HELD.test(p.name)).map((p) => p.name), ['linux-image-rpi-2712', 'rpi-eeprom']);
  assert.ok(validIpv4('101.127.1.2') && !validIpv4('<html>') && !validIpv4('1.2.3'));
});

test('honey files: believable content, safe paths', () => {
  let i = 0;
  const rand = (n) => Buffer.from(Array.from({ length: n }, () => (i++ * 37) & 255));
  const key = honeyContent('.ssh/deploy_key', rand);
  assert.ok(key.startsWith('-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA'));
  assert.ok(key.split('\n').every((l) => l.length <= 70 || l.startsWith('-----')));
  assert.match(honeyContent('.config/app/credentials', rand), /^\[default\]\naws_access_key_id = AKIA[A-Z0-9]{16}\naws_secret_access_key = [A-Za-z0-9+/]{40}\n/);
  assert.match(honeyContent('notes/tokens.txt', rand), /music-bot: +[A-Za-z0-9]+\.[A-Za-z0-9]{6}\.[\w-]{38}\n/);
  for (const p of HONEY_DEFAULTS) assert.ok(validHoneyPath(p), p);
  for (const p of ['../x', '/etc/passwd', 'a/../b', 'a/./b', 'x;rm -rf ~', '', 'é', 5]) assert.ok(!validHoneyPath(p), String(p));
});

test('honey files: inotify lines, recent processes, alert text', () => {
  assert.deepEqual(parseInotify('OPEN\t/home/alice/.config/app/credentials'), { events: ['OPEN'], path: '/home/alice/.config/app/credentials' });
  assert.deepEqual(parseInotify('CLOSE_NOWRITE,CLOSE\t/x').events, ['CLOSE_NOWRITE', 'CLOSE']);
  assert.equal(parseInotify('garbage'), null);
  assert.deepEqual(recentProcs('    5   900 alice    cat\n   30   777 root     ps\n  500     1 alice    node\n    9   900 alice    bash\n', 120, 6, 777), ['alice cat', 'alice bash']);
  assert.deepEqual(recentProcs('    4   900 alice    ps\n    3   777 alice    who\n', 120, 6, 777), ['alice ps'], 'a program named ps is still listed; only our own children are skipped');
  const t = honeyLine('.config/app/credentials', ['OPEN'], 0, 'alice    pts/0        2026-12-04 17:00 (192.168.1.9)\n', ['alice cat']);
  assert.match(t, /HONEY FILE TRIPPED.*`~\/\.config\/app\/credentials` was opened/);
  assert.match(t, /Logged in now: `alice +pts\/0 .*192\.168\.1\.9\)`/);
  assert.match(t, /Started in the last 2 minutes: `alice cat`/);
  assert.ok(!t.includes('put back'));
  assert.match(honeyLine('x', ['DELETE_SELF'], 0, '', []), /removed or moved.*\nLogged in now: nobody\nIt will be put back/s);
  assert.match(honeyLine('x', ['MODIFY'], 0, '', []), /was changed/);
});

test('AbuseIPDB CSV: public internet-trap addresses only, no secrets in comments', () => {
  const rec = (at, ev) => JSON.stringify({ at, ev });
  const text = [
    rec(2000, { k: 'hit', role: 'wan', svc: 'telnet', ip: '45.1.2.3', creds: [{ u: 'root', p: 'xc3511' }, { u: 'admin', p: 'admin' }] }),
    rec(1000, { k: 'hit', role: 'wan', svc: 'ssh', ip: '45.1.2.3', ident: 'SSH-2.0-Go' }),
    rec(3000, { k: 'hit', role: 'wan', svc: 'ssh', ip: '8.8.4.4' }),
    rec(3000, { k: 'hit', role: 'wan', svc: 'ssh', ip: '192.168.1.9' }),
    rec(3000, { k: 'hit', role: 'lan', svc: 'smb', ip: '192.168.1.50' }),
    rec(3000, { k: 'drop', conns: 1, events: 0, lost: 0 }),
  ].join('\n');
  const { csv, count } = buildCsv(text);
  const lines = csv.trim().split('\n');
  assert.equal(count, 2);
  assert.equal(lines[0], 'IP,Categories,ReportDate,Comment');
  assert.equal(lines[1], '45.1.2.3,"18,22,23",1970-01-01T00:00:01.000Z,"Unsolicited SSH and TELNET connections to a honeypot: 2 in one day, 2 login attempts."');
  assert.equal(lines[2], '8.8.4.4,"18,22",1970-01-01T00:00:03.000Z,"Unsolicited SSH connections to a honeypot: 1 in one day."');
  for (const secret of ['xc3511', 'admin', '192.168', '2323', 'SSH-2.0-Go']) assert.ok(!csv.includes(secret), secret);
  assert.equal(buildCsv(text, 1).count, 1);
});

test('AbuseIPDB upload sends the key as a header and the CSV as a file', async () => {
  let seen;
  const r = await bulkReport('k'.repeat(80), 'IP,Categories,ReportDate,Comment\n', async (url, init) => {
    seen = { url, init };
    return { ok: true, status: 200, json: async () => ({ data: { savedReports: 1, invalidReports: [] } }) };
  });
  assert.deepEqual(r, { ok: true, status: 200, saved: 1, invalid: 0 });
  assert.equal(seen.url, BULK_URL);
  assert.equal(seen.init.headers.Key, 'k'.repeat(80));
  assert.ok(seen.init.body instanceof FormData && seen.init.body.get('csv'));
  const fail = await bulkReport('k', 'x', async () => ({ ok: false, status: 429, json: async () => ({}) }));
  assert.deepEqual(fail, { ok: false, status: 429 });
});

test('canary passwords trip an alert, nothing else does', () => {
  const ev = { k: 'hit', role: 'lan', svc: 'http', ip: '192.168.1.50', lport: 8080, creds: [{ u: 'admin', p: 'test-canary-not-real' }] };
  assert.ok(canaryHit(ev, ['test-canary-not-real']));
  assert.ok(!canaryHit({ ...ev, creds: [{ u: 'admin', p: 'admin' }] }, ['test-canary-not-real']));
  assert.ok(!canaryHit({ ...ev, creds: undefined }, ['test-canary-not-real']));
  assert.ok(!canaryHit(ev, []));
  assert.match(canaryLine(ev, 0), /CANARY TRIPPED.*`192\.168\.1\.50`.*web admin \(port 8080\)/);
});
