// Print the collector's status and today's counts. Shows addresses, ports
// and counts only; attacker-typed text stays in the log.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { summarize } from '../collector/digest.mjs';
import { dayKey } from '../collector/store.mjs';
import { aliveFile } from '../lib/where.mjs';

const DATA = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'data');
const read = (f) => { try { return fs.readFileSync(path.join(DATA, f), 'utf8'); } catch { return null; } };

const st = JSON.parse(read('status.json') ?? 'null');
if (!st) { console.log('collector has not written a status yet'); process.exit(0); }
const age = Math.round((Date.now() - st.updated) / 1000);
console.log(`collector status ${age}s old, pipe ${st.pipe}, sensor run ${st.run ?? 'none yet'}`);
console.log(`rejected lines: ${JSON.stringify(st.rejected)}, sequence gaps: ${st.gaps}`);
const s = summarize(read(`events/${dayKey()}.jsonl`));
console.log(`today: internet trap ${s.wan} hits from ${s.wanIps.size} addresses, LAN tripwire ${s.lan} hits`);
for (const [ip, n] of [...s.lanIps].sort((a, b) => b[1] - a[1]).slice(0, 5)) console.log(`  LAN ${ip} ${n}`);
if (st.sensorLastSeen) console.log(`sensor last heard ${Math.round((Date.now() - st.sensorLastSeen) / 1000)}s ago`);
if (st.devices) console.log(`devices known: ${st.devices.known}${st.devices.learning ? ' (still learning, first 24 h)' : ''}, router ${st.devices.gateway ? st.devices.gateway.ip + ' ' + st.devices.gateway.mac : 'not seen yet'}`);
const geo = JSON.parse(read('geo/meta.json') ?? 'null');
console.log(`country table: ${geo ? geo.month + ', ' + geo.rows + ' rows' : 'not downloaded yet (first digest fetches it)'}`);
console.log(`webhook ${read('discord.json') ? 'set' : 'not set'}`);
if (st.snoozedUntil) console.log(`LAN alerts SNOOZED until ${new Date(st.snoozedUntil).toTimeString().slice(0, 5)} (snooze.cmd -Off to end)`);
// Counts only: the honey file names are root's secret (sudo cat /etc/honeypot/watch.json).
let alive = null;
try { alive = JSON.parse(fs.readFileSync(aliveFile(DATA), 'utf8')); } catch {}
console.log(`Pi watch (${alive?.root ? 'root' : 'user'}) checked in ${alive?.at ? Math.round((Date.now() - alive.at) / 1000) + 's ago' : 'never'}, honey files armed: ${alive?.honey ?? '?'}`);
