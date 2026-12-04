// Creates missing honey files in the home folder.
//
// The root Pi watch never writes into the home folder itself: a home folder
// is the user's ground, and a root process writing there could be tricked
// (a swapped-in symlink) into writing somewhere else. Instead it runs this
// file as the normal user, which can only write where that user already can.
// The list of paths comes on stdin, never on the command line, so it does not
// show up in the process list.
//
//   stdin:  ["relative/path", ...]
//   stdout: {"made": [...], "failed": [...]}

import fs from 'node:fs';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { validHoneyPath, honeyContent } from './checks.mjs';

// Returns the paths it created; existing files are left alone.
export function makeHoney(home, rels) {
  const made = [], failed = [];
  for (const rel of rels) {
    if (!validHoneyPath(rel)) { failed.push(String(rel).slice(0, 120)); continue; }
    const abs = path.join(home, rel);
    try {
      if (fs.existsSync(abs) || isLink(abs)) continue;
      fs.mkdirSync(path.dirname(abs), { recursive: true, mode: 0o700 });
      fs.writeFileSync(abs, honeyContent(rel, randomBytes), { mode: 0o600, flag: 'wx' });
      made.push(rel);
    } catch { failed.push(rel); }
  }
  return { made, failed };
}

function isLink(p) { try { return fs.lstatSync(p).isSymbolicLink(); } catch { return false; } }

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  let input = '';
  try { input = fs.readFileSync(0, 'utf8'); } catch {}
  let rels = [];
  try { rels = JSON.parse(input); } catch {}
  if (!Array.isArray(rels)) rels = [];
  const home = process.env.HOME;
  if (!home || !path.isAbsolute(home)) { console.log(JSON.stringify({ made: [], failed: rels })); process.exit(1); }
  console.log(JSON.stringify(makeHoney(home, rels.slice(0, 20))));
}
