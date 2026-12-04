// End-to-end check of the alert paths (run on the Pi by test-alert.cmd).
// Not named test-*.mjs on purpose: node --test would run it on every deploy.
//   1. posts a test message straight to the Discord webhook;
//   2. connects to the Pi's own fake FTP port (127.0.0.1:21) and checks that
//      the hit went sensor -> pipe -> collector and was counted. That hit
//      also sends a normal LAN tripwire alert from 127.0.0.1, unless alerts
//      are snoozed, 127.0.0.1 is on the ignore list or was alerted on in the
//      last 10 minutes;
//   3. reports how long ago the sensor and the Pi watch last checked in.
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { readWebhook, post } from '../lib/discord.mjs';
import { aliveFile } from '../lib/where.mjs';

const DATA = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'data');
const readJson = (f) => { try { return JSON.parse(fs.readFileSync(path.join(DATA, f), 'utf8')); } catch { return null; } };
const ago = (ms) => (ms ? `${Math.round((Date.now() - ms) / 1000)}s ago` : 'never');
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
let failed = 0;
const say = (ok, text) => { if (!ok) failed++; console.log(`${ok ? 'ok  ' : 'FAIL'}  ${text}`); };

const url = readWebhook(path.join(DATA, 'discord.json'));
if (!url) say(false, 'webhook: not set (run discord.cmd)');
else say(await post(url, `**Honeypot test:** the webhook works (test-alert.cmd, ${new Date().toTimeString().slice(0, 8)}).`), 'webhook: test message posted');

const lanBefore = readJson('status.json')?.today?.lan ?? 0;
const hit = await new Promise((resolve) => {
  const s = net.connect({ port: 21, host: '127.0.0.1', timeout: 5000 }, () => s.end('USER test-alert\r\nQUIT\r\n'));
  s.on('error', () => resolve(false));
  s.on('timeout', () => { s.destroy(); resolve(false); });
  s.on('close', () => resolve(true));
  s.resume();
});
if (!hit) say(false, 'sensor: could not connect to 127.0.0.1:21 (is honeypot-sensor running?)');
else {
  console.log('      waiting up to 60 s for the collector to count the hit...');
  let seen = false;
  for (let i = 0; i < 30 && !seen; i++) { await wait(2000); seen = (readJson('status.json')?.today?.lan ?? 0) > lanBefore; }
  say(seen, seen ? 'sensor -> pipe -> collector: test hit logged' : 'sensor -> pipe -> collector: test hit not counted within 60 s');
}

const st = readJson('status.json');
say(st && Date.now() - st.updated < 120000, `collector status updated ${ago(st?.updated)}`);
say(st?.sensorLastSeen && Date.now() - st.sensorLastSeen < 15 * 60000, `sensor heartbeat ${ago(st?.sensorLastSeen)}`);
let alive = null;
try { alive = JSON.parse(fs.readFileSync(aliveFile(DATA), 'utf8')); } catch {}
say(alive?.at && Date.now() - alive.at < 5 * 60000, `Pi watch checked in ${ago(alive?.at)}`);
if (st?.snoozedUntil) console.log(`note  LAN alerts are snoozed until ${new Date(st.snoozedUntil).toTimeString().slice(0, 5)}`);
console.log(failed ? `${failed} check(s) failed.` : 'All checks passed. Look in Discord for the test message and a LAN tripwire alert from 127.0.0.1.');
process.exit(failed ? 1 : 0);
