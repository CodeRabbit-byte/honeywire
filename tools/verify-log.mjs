// Check that past days' logs have not been changed.
//   node tools/verify-log.mjs              every recorded day: fingerprint now vs. when its digest was made
//   node tools/verify-log.mjs 2026-12-04   that day's fingerprint, to compare with the one in its Discord digest
// The copy in Discord is the one that counts: someone who can edit the log on
// the Pi could also edit data/history.json, but not the Discord message.
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Store } from '../collector/store.mjs';
import { logHash } from '../collector/history.mjs';

const DATA = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'data');
const store = new Store(path.join(DATA, 'events'));
const day = process.argv[2];

if (day) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) { console.error('usage: verify-log.mjs [YYYY-MM-DD]'); process.exit(1); }
  const text = store.read(day);
  console.log(text === null ? `${day}: no log` : `${day}: ${logHash(text)}`);
  process.exit(0);
}
let history = {};
try { history = JSON.parse(fs.readFileSync(path.join(DATA, 'history.json'), 'utf8')); } catch {}
let bad = 0;
for (const [d, rec] of Object.entries(history.days ?? {}).sort()) {
  if (!rec.hash) continue;
  const text = store.read(d);
  if (text === null) { console.log(`${d}  log deleted (kept 30 days)`); continue; }
  const ok = logHash(text) === rec.hash;
  if (!ok) bad++;
  console.log(`${d}  ${ok ? 'unchanged' : 'CHANGED since its digest'}`);
}
if (bad) { console.log(`${bad} day(s) changed. Compare with the fingerprints in the Discord digests.`); process.exit(2); }
