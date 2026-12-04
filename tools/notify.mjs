// Posts one fixed warning when a honeypot unit has stopped for good
// (systemd OnFailure, after its restart limit). Usage: notify.mjs <unit>
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { readWebhook, post, code } from '../lib/discord.mjs';

const DATA = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'data');
const unit = String(process.argv[2] ?? 'a honeypot unit').replace(/[^\w@.-]/g, '').slice(0, 80);
const url = readWebhook(path.join(DATA, 'discord.json'));
if (url) {
  await post(url, `**Honeypot warning:** ${code(unit)} kept crashing and systemd gave up on it. Run \`status.cmd\`; \`deploy-pi.cmd\` restarts it.`);
}
