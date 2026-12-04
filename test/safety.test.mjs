// The sensor faces the internet. Its code must never be able to run
// anything, load code at runtime, or make outbound connections.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { LAN_PORTS, WAN_PORTS, SERVICES } from '../lib/config.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const sensorFiles = ['sensor', 'lib'].flatMap((d) => fs.readdirSync(path.join(ROOT, d)).filter((f) => f.endsWith('.mjs')).map((f) => path.join(d, f)));

test('sensor code has no way to execute or fetch anything', () => {
  const banned = [/child_process/, /node:vm\b/, /worker_threads/, /\beval\s*\(/, /new\s+Function\b/, /\bimport\s*\(/, /net\.connect|createConnection/, /\bhttps?\.request|\bhttps?\.get\(/, /\bdgram\b/];
  for (const f of sensorFiles) {
    if (f === path.join('lib', 'discord.mjs')) continue; // collector only
    const src = fs.readFileSync(path.join(ROOT, f), 'utf8');
    for (const re of banned) assert.ok(!re.test(src), `${f} matches ${re}`);
  }
});

test('the sensor never imports the Discord module', () => {
  for (const f of sensorFiles.filter((f) => f.startsWith('sensor'))) {
    assert.ok(!/discord/.test(fs.readFileSync(path.join(ROOT, f), 'utf8')), f);
  }
});

test('the sensor unit keeps its sandbox', () => {
  const unit = fs.readFileSync(path.join(ROOT, 'pi', 'honeypot-sensor.service'), 'utf8');
  for (const line of [
    'User=hpsensor', 'NoNewPrivileges=yes', 'ProtectSystem=strict', 'ProtectHome=yes', 'PrivateTmp=yes',
    'CapabilityBoundingSet=CAP_NET_BIND_SERVICE', 'RestrictAddressFamilies=AF_INET',
    'SystemCallFilter=~@privileged @resources connect', 'SocketBindDeny=any', 'MemoryMax=160M',
  ]) assert.ok(unit.split('\n').includes(line), `missing ${line}`);
  // IPv4 only: no RestrictAddressFamilies directive may allow AF_INET6.
  assert.ok(!unit.split('\n').some((l) => /^RestrictAddressFamilies=.*AF_INET6/.test(l)), 'sensor must not allow AF_INET6');
});

test('the unit, firewall and config agree on the ports', () => {
  const unit = fs.readFileSync(path.join(ROOT, 'pi', 'honeypot-sensor.service'), 'utf8');
  const allowed = unit.split('\n').filter((l) => l.startsWith('SocketBindAllow=tcp:')).map((l) => Number(l.split(':')[1])).sort((a, b) => a - b);
  const want = [...LAN_PORTS, ...WAN_PORTS].map((p) => p.port).sort((a, b) => a - b);
  assert.deepEqual(allowed, want, 'SocketBindAllow lines must match lib/config.mjs exactly');
  assert.ok(LAN_PORTS.length <= 15 && WAN_PORTS.length <= 15, 'ufw takes at most 15 ports in one rule');
  for (const p of [...LAN_PORTS, ...WAN_PORTS]) assert.ok(SERVICES.includes(p.svc), p.svc);
  const sh = fs.readFileSync(path.join(ROOT, 'pi', 'install-root.sh'), 'utf8');
  assert.ok(!/^(LAN|WAN)_PORTS="\d/m.test(sh), 'install-root.sh must read the ports from lib/config.mjs');
  assert.match(sh, /timeout .*unattended-upgrade --dry-run/, 'the dry run must be bounded (an unbounded one held the apt lock)');
});

test('ssh-harden locks SSH to keys and rolls itself back without proof', () => {
  const sh = fs.readFileSync(path.join(ROOT, 'pi', 'ssh-harden.sh'), 'utf8');
  for (const line of ['PasswordAuthentication no', 'KbdInteractiveAuthentication no', 'PermitRootLogin no', 'AuthenticationMethods publickey']) {
    assert.ok(sh.split('\n').includes(line), `missing ${line}`);
  }
  assert.match(sh, /^AllowUsers \$OWNER@\$LAN_CIDR /m);
  assert.match(sh, /sshd -t/, 'settings are checked before reload');
  assert.match(sh, /systemctl reload ssh\.service/, 'reload, never restart: open sessions stay');
  assert.ok(!/systemctl restart ssh/.test(sh));
  assert.match(sh, /ROLLED BACK/);
  assert.match(sh, /refusing, this would lock you out/, 'refuses with no key installed');
});

test('no file outside test/ is named so that node --test would run it', () => {
  // deploy runs `node --test` on the Pi; a tool named test-*.mjs would run (and post to Discord) every time.
  const runnable = /^test-.*\.[cm]?js$|[._-]test\.[cm]?js$|^test\.[cm]?js$/;
  for (const d of ['sensor', 'lib', 'collector', 'watch', 'tools']) {
    for (const f of fs.readdirSync(path.join(ROOT, d))) assert.ok(!runnable.test(f), `${d}/${f}`);
  }
});

test('no home address, user name or live trap location is written into the code', () => {
  // These are public. The real LAN range is detected (pi/lan-cidr.sh); the
  // trusted PC, honey files, canaries and extra ports live only on the Pi
  // (data/ and /etc/honeypot).
  const files = ['sensor', 'lib', 'collector', 'watch', 'tools', 'pi', 'background', 'docs']
    .filter((d) => fs.existsSync(path.join(ROOT, d))) // the Pi gets no background/ or docs/
    .flatMap((d) => fs.readdirSync(path.join(ROOT, d), { recursive: true }).map((f) => path.join(d, f)))
    .filter((f) => fs.statSync(path.join(ROOT, f)).isFile())
    .concat(['README.md', 'package.json']);
  for (const f of files) {
    if (f === path.join('background', 'pi.json')) continue; // git-ignored, local only
    const src = fs.readFileSync(path.join(ROOT, f), 'utf8');
    assert.ok(!/\b192\.168\.\d+\.\d+/.test(src), `${f} has a 192.168.x.x address`);
    assert.ok(!/LAN_CIDR="\d/.test(src), `${f} hard-codes the LAN range`);
  }
  assert.match(fs.readFileSync(path.join(ROOT, 'pi', 'install-root.sh'), 'utf8'), /lan-cidr\.sh/);
  assert.match(fs.readFileSync(path.join(ROOT, 'pi', 'ssh-harden.sh'), 'utf8'), /lan-cidr\.sh/);
});

test('the sensor binds IPv4 only', () => {
  const src = fs.readFileSync(path.join(ROOT, 'sensor', 'sensor.mjs'), 'utf8');
  assert.ok(/host = '0\.0\.0\.0'/.test(src), "sensor must default host to '0.0.0.0'");
  assert.ok(!/'::'/.test(src), "sensor must not bind '::' (would expose ports over public IPv6)");
});
