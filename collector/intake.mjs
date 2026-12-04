// Read side of the pipe: split bytes into lines, check each one, track the
// sensor's sequence numbers so dropped or replayed lines show up.

import { MAX_LINE, decode } from '../lib/frame.mjs';

export class Splitter {
  constructor(max = MAX_LINE) {
    this.max = max;
    this.buf = '';
    this.skipping = false;
    this.overlong = 0;
  }

  feed(chunk) {
    const out = [];
    let s = this.buf + chunk.toString('latin1');
    let i;
    while ((i = s.indexOf('\n')) >= 0) {
      const line = s.slice(0, i);
      s = s.slice(i + 1);
      if (this.skipping) { this.skipping = false; this.overlong++; continue; }
      out.push(line);
    }
    if (s.length > this.max) { this.skipping = true; s = ''; }
    this.buf = s;
    return out;
  }
}

export class Intake {
  constructor(key) {
    this.key = key;
    this.splitter = new Splitter();
    this.run = null;
    this.lastSeq = -1;
    this.rejected = {}; // reason -> count
    this.gaps = 0;
  }

  // Returns the accepted messages in this chunk.
  feed(chunk) {
    const good = [];
    for (const line of this.splitter.feed(chunk)) {
      const r = decode(this.key, line);
      if (!r.ok) { this.reject(r.why); continue; }
      const m = r.msg;
      if (m.run !== this.run) { this.run = m.run; this.lastSeq = m.seq - 1; }
      if (m.seq <= this.lastSeq) { this.reject('replay'); continue; }
      this.gaps += m.seq - this.lastSeq - 1;
      this.lastSeq = m.seq;
      good.push(m);
    }
    if (this.splitter.overlong) { this.rejected.overlong = (this.rejected.overlong ?? 0) + this.splitter.overlong; this.splitter.overlong = 0; }
    return good;
  }

  reject(why) {
    const k = why.split(':')[0];
    this.rejected[k] = (this.rejected[k] ?? 0) + 1;
  }
}
