// Pi watch: alerts on signs that someone got into the real Pi, not the
// honeypot. Runs as the normal Pi user (pi/honeypot-watch.service) and
// only reads what that user can already read.
//
//   SSH logins from an address not in trustedSsh, bursts of failed logins
//   sudo use and failed sudo passwords
//   a new TCP port listening on the Pi
//   changes to files that grant access: SSH keys, sudo rules, sshd config,
//     cron, systemd units, passwd/group/shadow, shell start-up files
//   packages installed or upgraded (incl. automatic security updates),
//     reboot needed, kernel/firmware updates waiting (held from automatic)
//   disk space under 5 GB, collector not updating, public IP changed
//
// The first run of each check only records a baseline.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { createHash, randomBytes } from 'node:crypto';
import { spawn, execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { readWebhook, post, code } from '../lib/discord.mjs';
import {
  parseAuth, parseListen, listenKey, diffFiles, parseAptHistory, parseUpgradable, HELD, validIpv4,
  HONEY_DEFAULTS, validHoneyPath, honeyContent, parseInotify, recentProcs, honeyLine,
} from './checks.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DATA = path.join(ROOT, 'data');
const WEBHOOK_FILE = path.join(DATA, 'discord.json');
const CONFIG_FILE = path.join(DATA, 'config.json');
const STATE_FILE = path.join(DATA, 'watch.json');
const STATUS_FILE = path.join(DATA, 'status.json');
const ALIVE_FILE = path.join(DATA, 'watch-alive.json'); // the collector checks this
const HOME = os.homedir();
const MIN = 60000, HOUR = 60 * MIN;

const readJson = (f, d) => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch { return d; } };
const writeJson = (f, v) => { fs.writeFileSync(f + '.tmp', JSON.stringify(v) + '\n', { mode: 0o600 }); fs.renameSync(f + '.tmp', f); };
const run = (cmd, args) => new Promise((r) => execFile(cmd, args, { timeout: 60000, maxBuffer: 4 << 20 }, (err, out) => r(err && !out ? null : String(out))));

function config() {
  const w = readJson(CONFIG_FILE, {}).watch ?? {};
  return {
    on: w.enabled !== false,
    trustedSsh: Array.isArray(w.trustedSsh) ? w.trustedSsh : [], // your own PC's address goes in data/config.json
    publicIp: w.publicIp !== false,
    sudo: w.sudo !== false,
  };
}

const state = {
  files: null, ports: null, apt: null, publicIp: null,
  rebootNoted: false, heldNoted: '', heldCheckedAt: 0, diskNotedAt: 0, collectorDown: false, sshSeen: {},
  honeyMade: [], honey: [],
  ...readJson(STATE_FILE, {}),
};
const save = () => { try { writeJson(STATE_FILE, state); } catch (e) { console.error('state save failed:', e.code ?? e.message); } };

// ---- Discord, max 20 messages an hour ----
let queue = Promise.resolve();
let sent = [];
let capNoted = false;
function send(msgs) {
  const now = Date.now();
  sent = sent.filter((t) => now - t < HOUR);
  for (const m of msgs) {
    let text = m;
    if (sent.length >= 20) {
      if (capNoted) continue;
      capNoted = true;
      text = '**Pi watch:** alert limit reached for this hour; later alerts this hour are dropped.';
    } else capNoted = false;
    sent.push(now);
    queue = queue.then(() => { const url = readWebhook(WEBHOOK_FILE); return url ? post(url, text) : false; }).catch(() => false);
  }
}

// ---- SSH and sudo, live from the journal ----
const fails = new Map(); // ip -> [times]
const failNoted = new Map(); // ip -> time
const sudoSeen = new Map(); // cmd -> time
function onAuth(ev, now) {
  const cfg = config();
  if (!cfg.on) return;
  if (ev.k === 'ssh-ok') {
    if (cfg.trustedSsh.includes(ev.ip)) return;
    if (now - (state.sshSeen[ev.ip] ?? 0) < 24 * HOUR) return;
    state.sshSeen[ev.ip] = now;
    save();
    send([`**Pi login:** ${code(ev.user)} logged in over SSH from ${code(ev.ip, 45)} (${ev.method}). If this was not you, change the Pi's password and check ${code('~/.ssh/authorized_keys')}.`]);
  } else if (ev.k === 'ssh-fail') {
    const list = (fails.get(ev.ip) ?? []).filter((t) => now - t < 10 * MIN);
    list.push(now);
    fails.set(ev.ip, list);
    if (fails.size > 5000) fails.clear();
    if (list.length >= 5 && now - (failNoted.get(ev.ip) ?? 0) > 6 * HOUR) {
      failNoted.set(ev.ip, now);
      send([`**Pi warning:** ${list.length} failed SSH logins in 10 minutes from ${code(ev.ip, 45)} (last tried user ${code(ev.user)}). SSH only accepts your home network, so this is a device inside it.`]);
    }
  } else if (ev.k === 'sudo' && cfg.sudo) {
    if (now - (sudoSeen.get(ev.cmd) ?? 0) < 10 * MIN) return;
    sudoSeen.set(ev.cmd, now);
    if (sudoSeen.size > 500) sudoSeen.clear();
    send([`**Pi:** sudo used by ${code(ev.user)}: ${code(ev.cmd, 150)}`]);
  } else if (ev.k === 'sudo-fail') {
    send([`**Pi warning:** ${ev.n} wrong sudo password${ev.n === 1 ? '' : 's'} for ${code(ev.user)}.`]);
  }
}

function followJournal() {
  const p = spawn('journalctl', ['-f', '-n', '0', '-o', 'json', '-t', 'sshd', '-t', 'sshd-session', '-t', 'sudo'], { stdio: ['ignore', 'pipe', 'ignore'] });
  readline.createInterface({ input: p.stdout }).on('line', (line) => {
    let j;
    try { j = JSON.parse(line); } catch { return; }
    const ev = parseAuth(j.SYSLOG_IDENTIFIER, j.MESSAGE);
    if (ev) onAuth(ev, Date.now());
  });
  p.on('exit', () => setTimeout(followJournal, 30000));
  p.on('error', () => {});
}

// ---- listening ports ----
function ownerOf(inode) {
  const want = `socket:[${inode}]`;
  for (const pid of fs.readdirSync('/proc').filter((d) => /^\d+$/.test(d))) {
    let fds;
    try { fds = fs.readdirSync(`/proc/${pid}/fd`); } catch { continue; }
    for (const fd of fds) {
      try {
        if (fs.readlinkSync(`/proc/${pid}/fd/${fd}`) === want) {
          return fs.readFileSync(`/proc/${pid}/cmdline`, 'utf8').split('\0').filter(Boolean).join(' ').slice(0, 120);
        }
      } catch {}
    }
  }
  return null;
}

function checkPorts() {
  const now = [];
  for (const [f, v6] of [['/proc/net/tcp', false], ['/proc/net/tcp6', true]]) {
    try { now.push(...parseListen(fs.readFileSync(f, 'utf8'), v6)); } catch {}
  }
  const keyed = now.map((l) => ({ ...l, key: listenKey(l) })).filter((l) => l.key);
  if (!state.ports) { state.ports = [...new Set(keyed.map((l) => l.key))]; save(); return; }
  const known = new Set(state.ports);
  const fresh = keyed.filter((l) => !known.has(l.key));
  if (!fresh.length) return;
  for (const l of fresh) known.add(l.key);
  state.ports = [...known].slice(-500);
  save();
  if (!config().on) return;
  send(fresh.slice(0, 5).map((l) => {
    const who = ownerOf(l.inode);
    return `**Pi:** new port listening: ${code(l.key, 60)}` + (who ? ` by ${code(who, 120)}` : ' (owned by another user, maybe root)') + '. If you did not start something new, look into it.';
  }));
}

// ---- files that grant access ----
const FILES = [
  `${HOME}/.ssh/authorized_keys`, `${HOME}/.bashrc`, `${HOME}/.profile`,
  '/etc/passwd', '/etc/group', '/etc/shadow', '/etc/sudoers', '/etc/ssh/sshd_config',
  '/etc/crontab', '/etc/ld.so.preload', '/etc/rc.local', '/etc/hosts',
];
const DIRS = ['/etc/sudoers.d', '/etc/ssh/sshd_config.d', '/etc/cron.d', '/etc/systemd/system', `${HOME}/.config/systemd/user`, `${HOME}/.ssh`];

function sig(p) {
  let st;
  try { st = fs.lstatSync(p); } catch { return null; }
  if (st.isSymbolicLink()) { try { return 'link:' + fs.readlinkSync(p); } catch { return 'link'; } }
  if (st.isDirectory()) return 'dir';
  try {
    if (st.size > 1 << 20) throw new Error('big');
    return createHash('sha256').update(fs.readFileSync(p)).digest('hex').slice(0, 32);
  } catch {
    return `stat:${st.size}:${Math.round(st.mtimeMs)}:${st.ino}`;
  }
}

function walk(dir, depth, out) {
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    const p = path.join(dir, e.name);
    if (p.includes('honeypot-')) continue; // our own units change on every deploy that touches them
    if (honey.has(p)) continue;            // reading a honey file would trip it
    const s = sig(p);
    if (s) out[p] = s;
    if (e.isDirectory() && depth > 0) walk(p, depth - 1, out);
  }
}

async function checkFiles() {
  const now = {};
  for (const f of FILES) { const s = sig(f); if (s) now[f] = s; }
  for (const d of DIRS) walk(d, 1, now);
  const tab = await run('crontab', ['-l']);
  now['crontab -l'] = tab === null ? 'none' : createHash('sha256').update(tab).digest('hex').slice(0, 32);
  if (!state.files) { state.files = now; save(); return; }
  const changes = diffFiles(state.files, now);
  state.files = now;
  if (!changes.length) return;
  save();
  if (!config().on) return;
  const list = changes.slice(0, 12).map((c) => `${c.what} ${code(c.p, 90)}`).join('\n');
  send([`**Pi:** access-related files changed:\n${list}` + (changes.length > 12 ? `\n...and ${changes.length - 12} more` : '') +
    '\nExpected after your own installs or updates; otherwise look into it.']);
}

// ---- packages, reboots, held kernel/firmware ----
async function checkApt(now) {
  const LOG = '/var/log/apt/history.log';
  let st;
  try { st = fs.statSync(LOG); } catch { return; }
  if (!state.apt || state.apt.ino !== st.ino || st.size < state.apt.off) {
    const first = !state.apt;
    state.apt = { ino: st.ino, off: first ? st.size : 0 };
    if (first) { save(); return; }
  }
  if (st.size > state.apt.off) {
    const fd = fs.openSync(LOG, 'r');
    const len = Math.min(st.size - state.apt.off, 1 << 20);
    const buf = Buffer.alloc(len);
    fs.readSync(fd, buf, 0, len, state.apt.off);
    fs.closeSync(fd);
    state.apt.off += len;
    save();
    const msgs = [];
    for (const b of parseAptHistory(buf.toString('utf8'))) {
      const all = [...b.upgraded.map((x) => 'upgraded ' + x), ...b.installed.map((x) => 'installed ' + x), ...b.removed.map((x) => 'removed ' + x)];
      if (!all.length) continue;
      const how = /unattended-upgrade/.test(b.cmd) ? 'automatic security update' : 'apt';
      msgs.push(`**Pi packages changed** (${how}, ${b.date}): ` + all.slice(0, 12).map((x) => code(x, 80)).join(', ') + (all.length > 12 ? ` and ${all.length - 12} more` : ''));
    }
    if (config().on) send(msgs.slice(0, 3));
  }
  const reboot = fs.existsSync('/run/reboot-required');
  if (reboot && !state.rebootNoted) {
    let pkgs = '';
    try { pkgs = fs.readFileSync('/run/reboot-required.pkgs', 'utf8').trim().split('\n').join(', '); } catch {}
    state.rebootNoted = true;
    save();
    if (config().on) send([`**Pi:** a reboot is needed to finish updates${pkgs ? ` (${code(pkgs, 150)})` : ''}. Nothing reboots by itself; do it when convenient.`]);
  } else if (!reboot && state.rebootNoted) { state.rebootNoted = false; save(); }

  if (now - state.heldCheckedAt > 24 * HOUR) {
    state.heldCheckedAt = now;
    const out = await run('apt', ['list', '--upgradable']);
    const held = parseUpgradable(out ?? '').filter((p) => HELD.test(p.name));
    const key = held.map((p) => `${p.name}=${p.to}`).sort().join(' ');
    if (key && key !== state.heldNoted && config().on) {
      send([`**Pi:** kernel/firmware updates are waiting (held from automatic updates because this Pi runs a hand-installed kernel): ` +
        held.slice(0, 8).map((p) => code(`${p.name} ${p.from} -> ${p.to}`, 90)).join(', ') + '. Install by hand only when you can check the reboot.']);
    }
    state.heldNoted = key;
    save();
  }
}

// ---- disk, collector, public IP ----
function checkDisk(now) {
  try {
    const s = fs.statfsSync('/');
    const free = s.bavail * s.bsize;
    if (free < 5e9 && now - state.diskNotedAt > 24 * HOUR) {
      state.diskNotedAt = now;
      save();
      if (config().on) send([`**Pi warning:** only ${(free / 1e9).toFixed(1)} GB free on the SD card.`]);
    }
  } catch {}
}

function checkCollector(now) {
  const st = readJson(STATUS_FILE, null);
  const stale = !st || now - st.updated > 5 * MIN;
  if (stale && !state.collectorDown) {
    state.collectorDown = true;
    save();
    if (config().on) send(['**Honeypot warning:** the collector has not updated its status for 5 minutes. LAN alerts and digests are not being sent. Run `status.cmd`.']);
  } else if (!stale && state.collectorDown) {
    state.collectorDown = false;
    save();
    if (config().on) send(['**Honeypot:** the collector is running again.']);
  }
}

async function checkPublicIp() {
  if (!config().publicIp) return;
  let ip;
  try {
    const res = await fetch('https://api.ipify.org', { signal: AbortSignal.timeout(10000) });
    ip = (await res.text()).trim();
  } catch { return; }
  if (!validIpv4(ip)) return;
  if (state.publicIp && state.publicIp !== ip && config().on) {
    send([`**Pi:** your public IP changed: ${code(state.publicIp)} to ${code(ip)}. The router's port forwards still apply; anything that used the old address will not reach you.`]);
  }
  if (state.publicIp !== ip) { state.publicIp = ip; save(); }
}

// ---- honey files ----
// Only files this watch created itself are watched, so a real file of yours
// at one of these paths is never touched or alerted on.
let honey = new Map(); // absolute path -> path relative to home
let honeyProc = null;
let honeyOff = false;
const honeyNoted = new Map();

function honeyList() {
  const w = readJson(CONFIG_FILE, {}).watch ?? {};
  if (w.honeyFiles === false) return [];
  return Array.isArray(w.honeyFiles) ? w.honeyFiles.filter(validHoneyPath) : HONEY_DEFAULTS;
}

async function onHoney(line) {
  const ev = parseInotify(line);
  const rel = ev && honey.get(ev.path);
  if (!rel) return;
  const now = Date.now();
  const gone = ev.events.some((e) => e === 'DELETE_SELF' || e === 'MOVE_SELF');
  if (now - (honeyNoted.get(rel) ?? 0) >= 10 * MIN) {
    honeyNoted.set(rel, now);
    const [who, ps] = await Promise.all([run('who', []), run('ps', ['-eo', 'etimes=,ppid=,user=,comm=', '--sort=etimes'])]);
    if (config().on) send([honeyLine(rel, ev.events, now, who, recentProcs(ps, 120, 6, process.pid))]);
  }
  if (gone && honeyProc) honeyProc.kill(); // re-armed (and the file put back) on exit
}

function armHoney() {
  if (honeyOff) return;
  honey = new Map();
  const made = new Set(state.honeyMade);
  for (const rel of honeyList()) {
    const abs = path.join(HOME, rel);
    try {
      if (!fs.existsSync(abs)) {
        fs.mkdirSync(path.dirname(abs), { recursive: true, mode: 0o700 });
        fs.writeFileSync(abs, honeyContent(rel, randomBytes), { mode: 0o600, flag: 'wx' });
        made.add(rel);
      }
      if (!made.has(rel)) { console.error(`honey file skipped, a real file is there: ~/${rel}`); continue; }
      if (fs.lstatSync(abs).isFile()) honey.set(abs, rel);
    } catch (e) { console.error(`honey file ~/${rel}:`, e.code ?? e.message); }
  }
  state.honeyMade = [...made];
  state.honey = [...honey.values()];
  save();
  if (!honey.size) return;
  const p = spawn('inotifywait', ['-m', '-q', '--format', '%e\t%w', '-e', 'open,access,modify,attrib,move_self,delete_self', ...honey.keys()],
    { stdio: ['ignore', 'pipe', 'ignore'] });
  honeyProc = p;
  readline.createInterface({ input: p.stdout }).on('line', (l) => { onHoney(l).catch((e) => console.error('honey alert failed:', e.message)); });
  p.on('error', (e) => {
    if (e.code === 'ENOENT') { honeyOff = true; console.error('honey files off: inotifywait is not installed (apt install inotify-tools)'); }
  });
  p.on('close', () => { if (honeyProc === p) honeyProc = null; if (!honeyOff) setTimeout(armHoney, 30000); });
}

function main() {
  fs.mkdirSync(DATA, { recursive: true, mode: 0o700 });
  followJournal();
  armHoney();
  const safe = (f) => () => Promise.resolve().then(f).catch((e) => console.error('check failed:', e.message));
  const every = (ms, f, first = 5000) => { setTimeout(safe(f), first); setInterval(safe(f), ms); };
  every(MIN, () => checkPorts());
  every(MIN, () => checkCollector(Date.now()), 3 * MIN);
  every(5 * MIN, () => checkFiles(), 10000);
  every(10 * MIN, () => checkApt(Date.now()), 15000);
  every(10 * MIN, () => checkDisk(Date.now()), 20000);
  every(HOUR, () => checkPublicIp(), 30000);
  every(MIN, () => writeJson(ALIVE_FILE, { at: Date.now() }), 1000);
  process.on('SIGTERM', () => { save(); if (honeyProc) honeyProc.kill(); process.exit(0); });
  console.error('pi watch up');
}

main();
