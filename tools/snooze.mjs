// Pause LAN tripwire alerts while you scan your own network on purpose.
//   node tools/snooze.mjs 60     snooze for 60 minutes (at most 1440)
//   node tools/snooze.mjs off    end the snooze now
// Hits are still logged. Canary, health and Pi watch alerts are never
// snoozed. The collector posts to Discord when a snooze starts and ends.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const FILE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'data', 'snooze.json');
const arg = process.argv[2] ?? '60';

if (arg === 'off') {
  fs.rmSync(FILE, { force: true });
  console.log('Snooze ended. LAN tripwire alerts are back on within 30 seconds.');
  process.exit(0);
}
const min = Number(arg);
if (!Number.isInteger(min) || min < 1 || min > 1440) { console.error('usage: snooze.mjs <minutes 1-1440> | off'); process.exit(1); }
const set = Date.now();
const until = set + min * 60000;
fs.writeFileSync(FILE + '.tmp', JSON.stringify({ set, until }) + '\n', { mode: 0o600 });
fs.renameSync(FILE + '.tmp', FILE);
console.log(`LAN tripwire alerts snoozed until ${new Date(until).toTimeString().slice(0, 5)} (${min} min). Hits are still logged.`);
