// Posts one fixed warning when a honeypot unit has stopped for good
// (systemd OnFailure, after its restart limit). Usage: notify.mjs <unit>
// The root copy (for the root Pi watch) gets its webhook file from
// HONEYPOT_WEBHOOK; the user copy reads data/discord.json.
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { readWebhook, post, code } from '../lib/discord.mjs';

const DATA = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'data');
const unit = String(process.argv[2] ?? 'a honeypot unit').replace(/[^\w@.-]/g, '').slice(0, 80);
const asRoot = !!process.env.HONEYPOT_WEBHOOK;
const url = readWebhook(process.env.HONEYPOT_WEBHOOK || path.join(DATA, 'discord.json'));
if (url) {
  await post(url, `**Honeypot warning:** ${code(unit)} kept crashing and systemd gave up on it. Run \`status.cmd\`; ` +
    (asRoot ? '`root.cmd` restarts it.' : '`deploy-pi.cmd` restarts it.'));
}
