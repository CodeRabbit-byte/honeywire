// Pure parsing and decision logic for the Pi watch (watch.mjs). No I/O here,
// so every rule is testable.

import { isIPv4 } from 'node:net';
import { code } from '../lib/discord.mjs';

// ---- journal (sshd, sudo) ------------------------------------------------

// Turns one sshd/sudo journal message into an event, or null.
export function parseAuth(ident, msg) {
  if (typeof msg !== 'string') return null;
  if (ident === 'sshd' || ident === 'sshd-session') {
    let m = /^Accepted (\S+) for (\S+) from (\S+) port (\d+)/.exec(msg);
    if (m) return { k: 'ssh-ok', method: m[1], user: m[2], ip: m[3] };
    m = /^Failed (\S+) for (invalid user )?(\S+) from (\S+) port/.exec(msg);
    if (m) return { k: 'ssh-fail', user: m[3], ip: m[4] };
    m = /^Invalid user (\S*) from (\S+) port/.exec(msg);
    if (m) return { k: 'ssh-fail', user: m[1], ip: m[2] };
    return null;
  }
  if (ident === 'sudo') {
    let m = /^\s*(\S+) : .*?COMMAND=(.*)$/.exec(msg);
    if (m && !/incorrect password/.test(msg)) return { k: 'sudo', user: m[1], cmd: m[2] };
    m = /^\s*(\S+) : (\d+) incorrect password attempts?/.exec(msg);
    if (m) return { k: 'sudo-fail', user: m[1], n: Number(m[2]) };
    return null;
  }
  return null;
}

// ---- listening ports -----------------------------------------------------

function hexToV4(h) {
  const n = Number.parseInt(h, 16);
  return [n & 255, (n >>> 8) & 255, (n >>> 16) & 255, n >>> 24].join('.');
}

function hexToV6(h) {
  const words = [];
  for (let i = 0; i < 32; i += 8) {
    const g = h.slice(i, i + 8);
    const le = g.slice(6, 8) + g.slice(4, 6) + g.slice(2, 4) + g.slice(0, 2);
    words.push(le.slice(0, 4), le.slice(4, 8));
  }
  const g = words.map((w) => w.replace(/^0+(?=.)/, '').toLowerCase());
  // Compress the longest run of zero groups (two or more) to "::".
  let best = -1, bestLen = 1;
  for (let i = 0; i < 8;) {
    if (g[i] !== '0') { i++; continue; }
    let j = i;
    while (j < 8 && g[j] === '0') j++;
    if (j - i > bestLen) { best = i; bestLen = j - i; }
    i = j;
  }
  if (best < 0) return g.join(':');
  return g.slice(0, best).join(':') + '::' + g.slice(best + bestLen).join(':');
}

// Listening TCP sockets from /proc/net/tcp or tcp6 text.
export function parseListen(text, v6 = false) {
  const out = [];
  for (const line of String(text).split('\n').slice(1)) {
    const f = line.trim().split(/\s+/);
    if (f.length < 10 || f[3] !== '0A') continue;
    const [addr, port] = f[1].split(':');
    out.push({ addr: v6 ? hexToV6(addr) : hexToV4(addr), port: Number.parseInt(port, 16), inode: f[9] });
  }
  return out;
}

const isLoopback = (a) => a.startsWith('127.') || a === '::1';

// Key for a listener; null for ones not worth tracking (short-lived test
// servers on loopback with an ephemeral port).
export function listenKey(l) {
  if (isLoopback(l.addr) && l.port >= 32768) return null;
  return `${l.addr}:${l.port}`;
}

// ---- files ---------------------------------------------------------------

// Compares two { path: signature } maps.
export function diffFiles(before, after) {
  const changes = [];
  for (const [p, sig] of Object.entries(after)) {
    if (!(p in before)) changes.push({ p, what: 'new' });
    else if (before[p] !== sig) changes.push({ p, what: 'changed' });
  }
  for (const p of Object.keys(before)) if (!(p in after)) changes.push({ p, what: 'removed' });
  return changes;
}

// ---- apt history ---------------------------------------------------------

// Parses /var/log/apt/history.log blocks into { date, cmd, upgraded:[...], installed:[...], removed:[...] }.
export function parseAptHistory(text) {
  const out = [];
  for (const block of String(text).split(/\n\s*\n/)) {
    const get = (k) => (new RegExp(`^${k}: (.*)$`, 'm').exec(block) ?? [])[1];
    const date = get('Start-Date');
    if (!date) continue;
    const pkgs = (s) => (s ? s.split(/\),\s*/).map((p) => p.replace(/\)$/, '')).map((p) => {
      const m = /^([^:\s]+)(?::\S+)? \((.*)$/.exec(p.trim());
      if (!m) return null;
      const v = m[2].split(', ');
      return v.length > 1 ? `${m[1]} ${v[0]} -> ${v[1]}` : `${m[1]} ${v[0]}`;
    }).filter(Boolean) : []);
    out.push({
      date, cmd: get('Commandline') ?? '',
      upgraded: pkgs(get('Upgrade')), installed: pkgs(get('Install')), removed: pkgs(get('Remove') ?? get('Purge')),
    });
  }
  return out;
}

// Upgradable packages that are held out of automatic updates (kernel/firmware).
export const HELD = /^(linux-image|linux-headers|linux-kbuild|raspi-firmware|rpi-eeprom|raspberrypi-kernel|raspberrypi-bootloader|linux-libc-dev)/;

export function parseUpgradable(text) {
  const out = [];
  for (const line of String(text).split('\n')) {
    const m = /^([^/\s]+)\/\S+ (\S+) \S+ \[upgradable from: ([^\]]+)\]/.exec(line);
    if (m) out.push({ name: m[1], to: m[2], from: m[3] });
  }
  return out;
}

export const validIpv4 = (s) => isIPv4(String(s).trim());

// ---- honey files -----------------------------------------------------------
// Fake secrets in the home folder that nothing legitimate ever opens. Any
// open, read, change or removal means someone (or some program) on the Pi
// is looking through files. Paths are relative to the home folder.

// These defaults are public: anyone who reads this code knows them. List
// names of your own in data/config.json (watch.honeyFiles) instead.
export const HONEY_DEFAULTS = ['.ssh/id_ed25519.old', '.config/backup/credentials', 'Documents/passwords.txt'];
export const validHoneyPath = (s) => typeof s === 'string' && /^[\w.][\w.\-/ ]{0,119}$/.test(s) && !s.split('/').some((p) => p === '..' || p === '.');

const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const pick = (rand, set, n) => [...rand(n)].map((b) => set[b % set.length]).join('');

// Believable fake content for a honey file. rand(n) returns n random bytes.
export function honeyContent(rel, rand) {
  const name = rel.split('/').pop();
  if (/id_|\.pem$|key/i.test(name)) {
    const body = Buffer.concat([Buffer.from('openssh-key-v1\0', 'latin1'), rand(1600)]).toString('base64');
    return '-----BEGIN OPENSSH PRIVATE KEY-----\n' + body.match(/.{1,70}/g).join('\n') + '\n-----END OPENSSH PRIVATE KEY-----\n';
  }
  if (/credentials/i.test(name)) {
    return `[default]\naws_access_key_id = AKIA${pick(rand, ALNUM, 16)}\naws_secret_access_key = ${pick(rand, B64 + '+/', 40)}\nregion = us-east-1\n`;
  }
  const token = () => `${Buffer.from(String(1e17 + (rand(4).readUInt32BE(0) % 9e8) * 1e8)).toString('base64').replace(/=+$/, '')}.${pick(rand, B64, 6)}.${pick(rand, B64 + '-_', 38)}`;
  return 'Discord bot tokens - backup copy, do not share\n\n' +
    `music-bot:   ${token()}\nmod-bot:     ${token()}\nstats-bot:   ${token()}\n\nPi sudo: ${pick(rand, B64, 14)}\n`;
}

// One line of `inotifywait --format '%e\t%w'` output.
export function parseInotify(line) {
  const m = /^([A-Z_,]+)\t(\/.+)$/.exec(String(line));
  return m ? { events: m[1].split(','), path: m[2] } : null;
}

// Processes started in the last maxSec seconds, from
// `ps -eo etimes=,ppid=,user=,comm=`. Names only (never arguments, which can
// hold secrets). The watch's own helpers (ps, who) are skipped by parent
// PID, not by name, so a program cannot hide by calling itself "ps".
export function recentProcs(text, maxSec = 120, n = 6, ownPid = -1) {
  const out = [];
  for (const line of String(text ?? '').split('\n')) {
    const m = /^\s*(\d+)\s+(\d+)\s+(\S+)\s+(.+?)\s*$/.exec(line);
    if (!m || Number(m[1]) > maxSec || Number(m[2]) === ownPid) continue;
    out.push(`${m[3]} ${m[4]}`);
    if (out.length >= n) break;
  }
  return out;
}

const clock = (ms) => new Date(ms).toTimeString().slice(0, 8);

export function honeyLine(rel, events, at, who, procs) {
  const gone = events.some((e) => e === 'DELETE_SELF' || e === 'MOVE_SELF');
  const how = gone ? 'was removed or moved' : events.includes('MODIFY') ? 'was changed' : events.includes('ATTRIB') ? 'had its permissions or times changed' : 'was opened';
  const sessions = String(who ?? '').trim().split('\n').filter(Boolean).slice(0, 5).join('; ');
  return `**HONEY FILE TRIPPED on the Pi:** ${code('~/' + rel)} ${how} at ${clock(at)} (${events.join(', ')}). ` +
    'Nothing you run uses that file, so someone or something on the Pi is going through your files.' +
    `\nLogged in now: ${sessions ? code(sessions, 300) : 'nobody'}` +
    (procs.length ? `\nStarted in the last 2 minutes: ${code(procs.join(', '), 300)}` : '') +
    (gone ? '\nIt will be put back in 30 seconds.' : '') +
    '\nCheck who is logged in, recent SSH logins and running programs. Repeats for this file are held back for 10 minutes.';
}
