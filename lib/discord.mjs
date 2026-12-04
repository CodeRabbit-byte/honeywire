// Discord webhook posting. The webhook URL is a secret: it is read from
// data/discord.json when needed and never printed or logged.
//
// Attacker text only ever appears inside inline code, with backticks
// replaced, and every post sets allowed_mentions to nothing (no @everyone,
// no role or user pings) and suppresses link previews.

import fs from 'node:fs';

export const WEBHOOK_RE = /^https:\/\/(discord\.com|discordapp\.com)\/api\/webhooks\/\d{5,25}\/[\w-]{20,200}$/;
const SUPPRESS_EMBEDS = 1 << 2;

export function code(s, max = 120) {
  const t = String(s ?? '').replace(/`/g, "'").replace(/[\r\n]/g, ' ').slice(0, max);
  return '`' + (t.length ? t : ' ') + '`';
}

export function readWebhook(file) {
  try {
    const url = JSON.parse(fs.readFileSync(file, 'utf8')).webhook;
    return typeof url === 'string' && WEBHOOK_RE.test(url) ? url : null;
  } catch {
    return null;
  }
}

export function payload(content) {
  return { content: content.slice(0, 1990), allowed_mentions: { parse: [] }, flags: SUPPRESS_EMBEDS };
}

// Returns true when Discord accepted the post.
export async function post(url, content, fetchImpl = fetch) {
  if (!url || !WEBHOOK_RE.test(url)) return false;
  for (let attempt = 0; attempt < 2; attempt++) {
    let res;
    try {
      res = await fetchImpl(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(payload(content)),
        signal: AbortSignal.timeout(10000),
      });
    } catch {
      return false;
    }
    if (res.ok) return true;
    if (res.status !== 429) return false;
    let wait = 2;
    try { wait = Math.min(30, Number((await res.json()).retry_after) || 2); } catch {}
    await new Promise((r) => setTimeout(r, wait * 1000));
  }
  return false;
}
