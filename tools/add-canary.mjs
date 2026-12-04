// Adds one canary password, read from stdin, to data/canary.json.
// Called over SSH by background\canary.ps1; the password is never an argument.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const DATA = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'data');
const FILE = path.join(DATA, 'canary.json');
const pw = fs.readFileSync(0, 'utf8').trim();
if (!/^[\x21-\x7e]{8,64}$/.test(pw)) { console.error('canary password must be 8-64 printable characters'); process.exit(1); }
let c = { passwords: [] };
try { c = JSON.parse(fs.readFileSync(FILE, 'utf8')); } catch {}
if (!Array.isArray(c.passwords)) c.passwords = [];
if (!c.passwords.includes(pw)) c.passwords.push(pw);
fs.mkdirSync(DATA, { recursive: true, mode: 0o700 });
fs.writeFileSync(FILE + '.tmp', JSON.stringify(c) + '\n', { mode: 0o600 });
fs.renameSync(FILE + '.tmp', FILE);
console.log(`armed (${c.passwords.length} canar${c.passwords.length === 1 ? 'y' : 'ies'})`);
