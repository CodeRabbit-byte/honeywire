// The collector: the only reader of the sensor's one-way pipe.
//
// Runs as the normal Pi user (pi/honeypot-collector.service). Every line is
// checked (size, printable ASCII, HMAC, strict schema, sequence) before it
// is used; bad lines are counted and dropped. Good events go to the daily
// log in data/events/, LAN tripwire hits go to Discord at once, and a digest
// of the internet trap is posted once a day just after midnight. It also
// warns when the honeypot itself breaks (health.mjs), alerts on new devices
// joining the network (devices.mjs), looks up attacker countries offline
// (geo.mjs) and gzips finished days.

import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { FIFO, KEY_FILE } from '../lib/config.mjs';
import { readWebhook, post } from '../lib/discord.mjs';
import { Intake } from './intake.mjs';
import { Store, dayKey } from './store.mjs';
import { AlertPolicy, canaryHit, canaryLine } from './alerts.mjs';
import { readAbuseKey, buildCsv, bulkReport } from './abuse.mjs';
import { summarize, digestText } from './digest.mjs';
import { Health } from './health.mjs';
import { Devices, parseArp, parseRoute, sweep } from './devices.mjs';
import { logHash, dayRecord, addDay, weeklyText } from './history.mjs';
import * as geo from './geo.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DATA = path.join(ROOT, 'data');
const WEBHOOK_FILE = path.join(DATA, 'discord.json');
const CONFIG_FILE = path.join(DATA, 'config.json');
const DIGEST_FILE = path.join(DATA, 'digest.json');
const STATUS_FILE = path.join(DATA, 'status.json');
const HEALTH_FILE = path.join(DATA, 'health.json');
const DEVICES_FILE = path.join(DATA, 'devices.json');
const GEO_DIR = path.join(DATA, 'geo');
const ABUSE_FILE = path.join(DATA, 'abuseipdb.json');
const CANARY_FILE = path.join(DATA, 'canary.json');
const HISTORY_FILE = path.join(DATA, 'history.json');
const SNOOZE_FILE = path.join(DATA, 'snooze.json');
const WATCH_ALIVE_FILE = path.join(DATA, 'watch-alive.json');
const MAX_SNOOZE = 24 * 3600000;
const { O_RDWR, O_NONBLOCK } = fs.constants;
const O_NOFOLLOW = fs.constants.O_NOFOLLOW ?? 0;

const readJson = (f, fallback) => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch { return fallback; } };
const writeJson = (f, v) => { fs.writeFileSync(f + '.tmp', JSON.stringify(v, null, 2) + '\n', { mode: 0o600 }); fs.renameSync(f + '.tmp', f); };

function loadConfig() {
  const c = readJson(CONFIG_FILE, {});
  return {
    ignoreLan: Array.isArray(c.ignoreLan) ? c.ignoreLan.filter((s) => typeof s === 'string') : [],
    lanAlerts: c.lanAlerts !== false,
    digest: c.digest !== false,
    health: c.health !== false,
    devices: c.devices !== false,
    countries: c.countries !== false,
    abuse: c.abuseipdb !== false,
    weekly: c.weekly !== false,
    watchOn: c.watch?.enabled !== false,
    canaries: (readJson(CANARY_FILE, {}).passwords ?? []).filter((s) => typeof s === 'string' && s.length >= 8),
  };
}

function readKey() {
  const key = Buffer.from(fs.readFileSync(KEY_FILE, 'utf8').trim(), 'hex');
  if (key.length !== 32) throw new Error(`${KEY_FILE} must hold 64 hex characters`);
  return key;
}

// Before root.cmd has run there is no key yet: wait quietly for it.
function start() {
  fs.mkdirSync(DATA, { recursive: true, mode: 0o700 });
  let said = false;
  const attempt = () => {
    let key;
    try { key = readKey(); } catch (e) {
      if (!said) { console.error(`waiting for ${KEY_FILE}: ${e.code ?? e.message}`); said = true; }
      setTimeout(attempt, 30000);
      return;
    }
    main(key);
  };
  attempt();
}

function main(key) {
  const store = new Store(path.join(DATA, 'events'));
  const intake = new Intake(key);
  const policy = new AlertPolicy();
  let cfg = loadConfig();
  const health = new Health(readJson(HEALTH_FILE, {}));
  const devices = new Devices(readJson(DEVICES_FILE, {}));
  const status = { since: Date.now(), day: dayKey(), today: { wan: 0, lan: 0 }, pipe: 'waiting', last: null };

  // Posts go out one at a time, in order.
  let queue = Promise.resolve();
  const send = (msgs) => {
    for (const m of msgs) {
      queue = queue.then(() => { const url = readWebhook(WEBHOOK_FILE); return url ? post(url, m) : false; }).catch(() => false);
    }
  };

  // Snooze (snooze.cmd): LAN tripwire alerts pause while you scan your own
  // network; hits are still logged. Never longer than 24 hours from when it
  // was set. Canary, health and Pi watch alerts are never snoozed.
  let snoozeRead = { at: 0, until: 0 };
  const snoozedUntil = (now) => {
    if (now - snoozeRead.at > 2000) {
      const z = readJson(SNOOZE_FILE, {});
      const set = Number(z.set) || 0, until = Number(z.until) || 0;
      snoozeRead = { at: now, until: Math.min(until, set + MAX_SNOOZE) };
    }
    return snoozeRead.until;
  };
  let snooze = { noted: 0, hits: 0 };

  const onChunk = (chunk) => {
    const now = Date.now();
    for (const m of intake.feed(chunk)) {
      const e = m.ev;
      const back = health.onMessage(e, now);
      if (cfg.health) send(back);
      if (e.k === 'beat') continue; // heartbeats are not logged
      store.add({ at: now, run: m.run, seq: m.seq, t: m.t, ev: e }, now);
      if (e.k !== 'hit') continue;
      if (status.day !== dayKey(now)) { status.day = dayKey(now); status.today = { wan: 0, lan: 0 }; }
      status.today[e.role]++;
      status.last = { at: now, role: e.role, svc: e.svc, port: e.lport };
      if (canaryHit(e, cfg.canaries)) send([canaryLine(e, now)]); // always, no cooldown, no ignore list
      else if (e.muted) continue; // over the per-IP budget: logged above, not alerted
      else if (e.role === 'lan' && cfg.lanAlerts) {
        if (now < snoozedUntil(now)) snooze.hits++;
        else send(policy.onHit(e, now, cfg.ignoreLan));
      }
    }
  };

  let warned = false;
  const openPipe = () => {
    try {
      if (!fs.lstatSync(FIFO).isFIFO()) throw new Error(`${FIFO} is not a FIFO`);
      const fd = fs.openSync(FIFO, O_RDWR | O_NONBLOCK | O_NOFOLLOW);
      if (!fs.fstatSync(fd).isFIFO()) { fs.closeSync(fd); throw new Error(`${FIFO} is not a FIFO`); }
      const sock = new net.Socket({ fd, readable: true, writable: false });
      sock.on('data', onChunk);
      sock.on('error', (e) => console.error('pipe error:', e.code ?? e.message));
      sock.on('close', () => { status.pipe = 'waiting'; setTimeout(openPipe, 10000); });
      status.pipe = 'open';
      warned = false;
      console.error(`reading ${FIFO}`);
    } catch (e) {
      if (!warned) { console.error(`waiting for ${FIFO}: ${e.code ?? e.message}`); warned = true; }
      setTimeout(openPipe, 10000);
    }
  };
  openPipe();

  let digestFails = 0;
  let weeklyFails = 0;
  const digest = async (now) => {
    const d = new Date(now);
    if (d.getHours() * 60 + d.getMinutes() < 5) return;
    const yesterday = dayKey(now - 86400000);
    const state = readJson(DIGEST_FILE, {});
    if (state.last !== yesterday) {
      const text = store.read(yesterday);
      const s = text === null ? null : summarize(text);
      const hash = text === null ? null : logHash(text);
      let table = null;
      if (s && cfg.countries) {
        try { await geo.update(GEO_DIR, now); } catch {}
        table = geo.load(GEO_DIR);
      }
      let note = null;
      const abuseKey = readAbuseKey(ABUSE_FILE);
      if (text !== null && abuseKey && cfg.abuse && state.abuseLast !== yesterday) {
        const { csv, count } = buildCsv(text);
        if (count) {
          const r = await bulkReport(abuseKey, csv);
          note = r.ok ? `Reported ${r.saved} address${r.saved === 1 ? '' : 'es'} to AbuseIPDB${r.invalid ? ` (${r.invalid} refused)` : ''}.`
            : `AbuseIPDB report failed (${r.status}); not retried for this day.`;
        }
        state.abuseLast = yesterday;
        writeJson(DIGEST_FILE, state);
      }
      if (state.histLast !== yesterday) {
        const rec = dayRecord(s, { lookup: table ? (ip) => table.lookup(ip) : null, hash });
        writeJson(HISTORY_FILE, addDay(readJson(HISTORY_FILE, {}), yesterday, rec));
        state.histLast = yesterday;
        writeJson(DIGEST_FILE, state);
      }
      let ok = true;
      if (s && cfg.digest) {
        const url = readWebhook(WEBHOOK_FILE);
        if (url) ok = await post(url, digestText(yesterday, s, { skipped: store.skippedOn(yesterday), geo: table, note, hash }));
      }
      if (!ok && ++digestFails < 5) return;
      digestFails = 0;
      state.last = yesterday;
      writeJson(DIGEST_FILE, state);
      store.prune(now);
      store.compress(now);
    }
    // Weekly report, Monday just after the daily digest, for Monday to Sunday.
    if (d.getDay() === 1 && cfg.weekly && state.weekLast !== yesterday) {
      const text = weeklyText(readJson(HISTORY_FILE, {}), yesterday);
      const url = readWebhook(WEBHOOK_FILE);
      const ok = text && url ? await post(url, text) : true;
      if (!ok && ++weeklyFails < 5) return;
      weeklyFails = 0;
      state.weekLast = yesterday;
      writeJson(DIGEST_FILE, state);
    }
  };

  // New devices: a light ARP sweep every 5 minutes, then read the table.
  const lookAtNetwork = () => {
    if (!cfg.devices) return;
    let route = null;
    try { route = parseRoute(fs.readFileSync('/proc/net/route', 'utf8')); } catch { return; }
    if (!route) return;
    sweep().catch(() => {}).finally(() => setTimeout(() => {
      try {
        const now = Date.now();
        const seen = parseArp(fs.readFileSync('/proc/net/arp', 'utf8')).filter((e) => e.dev === route.iface);
        send(devices.observe(seen, now, route.gateway));
        if (devices.changed) { writeJson(DEVICES_FILE, devices.state()); devices.changed = false; }
      } catch (e) { console.error('device check failed:', e.code ?? e.message); }
    }, 5000));
  };
  setTimeout(lookAtNetwork, 20000);
  setInterval(lookAtNetwork, 5 * 60000);

  // The Pi watch checks the collector; this checks the Pi watch. A watch
  // stopped with `systemctl --user stop` never trips its crash watchdog, so
  // its once-a-minute check-in file is the only sign. 10 minutes of grace
  // after this collector starts, for reboots.
  const born = Date.now();
  let watchDown = false;
  const checkWatch = (now) => {
    if (!cfg.watchOn || now - born < 10 * 60000) return;
    const at = Number(readJson(WATCH_ALIVE_FILE, {}).at) || 0;
    const stale = now - at > 10 * 60000;
    if (stale && !watchDown) {
      watchDown = true;
      send(['**Pi watch warning:** the Pi watch has not checked in for 10 minutes, so SSH logins, sudo, new ports, file changes and honey files are not being watched. If you did not stop it, someone else may have. Run `status.cmd`.']);
    } else if (!stale && watchDown) {
      watchDown = false;
      send(['**Pi watch:** running again.']);
    }
  };

  // Health: rejected lines since the last look, silence, losses.
  const seenRejected = {};
  let lastHealthSave = 0;
  setInterval(() => {
    const now = Date.now();
    for (const [k, n] of Object.entries(intake.rejected)) {
      const d = n - (seenRejected[k] ?? 0);
      if (d > 0) health.onRejected(k, d);
      seenRejected[k] = n;
    }
    const msgs = health.tick(now);
    if (cfg.health) send(msgs);
    checkWatch(now);
    if (msgs.length || now - lastHealthSave > 5 * 60000) {
      try { writeJson(HEALTH_FILE, health.state()); lastHealthSave = now; } catch {}
    }
  }, 60000);

  setInterval(() => { try { store.flush(); } catch (e) { console.error('log write failed:', e.code ?? e.message); } }, 15000);
  setInterval(() => {
    const now = Date.now();
    cfg = loadConfig();
    if (cfg.lanAlerts) send(policy.tick(now));
    const until = snoozedUntil(now);
    const clock = (ms) => new Date(ms).toTimeString().slice(0, 5);
    if (until > now && snooze.noted !== until) {
      snooze.noted = until;
      send([`**Honeypot:** LAN tripwire alerts snoozed until ${clock(until)}. Hits are still logged; canary, health and Pi watch alerts still come through. If you did not run snooze.cmd, someone with access to the Pi did.`]);
    } else if (until <= now && snooze.noted) {
      send([`**Honeypot:** LAN tripwire alerts are back on. ${snooze.hits} hit${snooze.hits === 1 ? '' : 's'} while snoozed (in the log and the next digest).`]);
      snooze = { noted: 0, hits: 0 };
    }
    try {
      writeJson(STATUS_FILE, {
        updated: now, ...status, rejected: intake.rejected, gaps: intake.gaps, run: intake.run,
        sensorLastSeen: health.state().lastSensorAt,
        snoozedUntil: until > now ? until : null,
        devices: { known: Object.keys(devices.state().known).length, learning: !devices.state().learned, gateway: devices.state().gateway },
      });
    } catch {}
  }, 30000);
  setInterval(() => { digest(Date.now()).catch((e) => console.error('digest failed:', e.message)); }, 60000);

  const stop = () => {
    try { store.flush(); } catch {}
    try { writeJson(HEALTH_FILE, health.state()); writeJson(DEVICES_FILE, devices.state()); } catch {}
    process.exit(0);
  };
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
  console.error('honeypot collector up');
}

start();
