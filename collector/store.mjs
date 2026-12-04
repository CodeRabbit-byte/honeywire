// Append-only event log, one file per local day, batched to spare the SD
// card. Each day is capped; past the cap events are counted, not written.
// Finished days are gzipped (about 5-10x smaller). Files older than
// keepDays are deleted.

import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

export function dayKey(ms = Date.now()) {
  const d = new Date(ms);
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

export class Store {
  constructor(dir, { dayCapBytes = 20 * 1024 * 1024, keepDays = 30 } = {}) {
    this.dir = dir;
    this.cap = dayCapBytes;
    this.keepDays = keepDays;
    this.pending = [];
    this.day = null;
    this.bytes = 0;
    this.skipped = new Map(); // day -> events past the cap
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }

  file(day) { return path.join(this.dir, `${day}.jsonl`); }

  add(rec, now = Date.now()) {
    this.pending.push({ day: dayKey(now), line: JSON.stringify(rec) + '\n' });
  }

  flush() {
    if (!this.pending.length) return;
    const byDay = new Map();
    for (const { day, line } of this.pending) {
      if (day !== this.day) {
        this.day = day;
        try { this.bytes = fs.statSync(this.file(day)).size; } catch { this.bytes = 0; }
        for (const d of this.skipped.keys()) if (d < dayKey(Date.now() - 3 * 86400000)) this.skipped.delete(d);
      }
      if (this.bytes + line.length > this.cap) { this.skipped.set(day, (this.skipped.get(day) ?? 0) + 1); continue; }
      this.bytes += line.length;
      byDay.set(day, (byDay.get(day) ?? '') + line);
    }
    this.pending = [];
    for (const [day, text] of byDay) fs.appendFileSync(this.file(day), text, { mode: 0o600 });
  }

  prune(now = Date.now()) {
    const oldest = dayKey(now - this.keepDays * 86400000);
    for (const f of fs.readdirSync(this.dir)) {
      const m = /^(\d{4}-\d{2}-\d{2})\.jsonl(\.gz)?$/.exec(f);
      if (m && m[1] < oldest) fs.rmSync(path.join(this.dir, f), { force: true });
    }
  }

  skippedOn(day) { return this.skipped.get(day) ?? 0; }

  // Gzips every plain day file older than yesterday (yesterday stays plain
  // until its digest is done). A day that has both keeps both: read() joins.
  compress(now = Date.now()) {
    const yesterday = dayKey(now - 86400000);
    for (const f of fs.readdirSync(this.dir)) {
      const m = /^(\d{4}-\d{2}-\d{2})\.jsonl$/.exec(f);
      if (!m || m[1] >= yesterday) continue;
      const plain = path.join(this.dir, f);
      const gz = plain + '.gz';
      const old = fs.existsSync(gz) ? zlib.gunzipSync(fs.readFileSync(gz)) : Buffer.alloc(0);
      fs.writeFileSync(gz + '.tmp', zlib.gzipSync(Buffer.concat([old, fs.readFileSync(plain)]), { level: 9 }), { mode: 0o600 });
      fs.renameSync(gz + '.tmp', gz);
      fs.rmSync(plain);
    }
  }

  read(day) {
    let text = null;
    try { text = zlib.gunzipSync(fs.readFileSync(this.file(day) + '.gz')).toString('utf8'); } catch {}
    try { text = (text ?? '') + fs.readFileSync(this.file(day), 'utf8'); } catch {}
    return text;
  }
}
