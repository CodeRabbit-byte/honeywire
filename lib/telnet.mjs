// Split a telnet (or plain text) byte stream into lines.
//
// Telnet option negotiation (IAC sequences) is dropped, never answered. CR,
// LF, CR LF and CR NUL each end one line. A line keeps at most `max` bytes;
// the rest of an over-long line is thrown away.

const IAC = 255, SB = 250, SE = 240;

export class LineReader {
  constructor(max = 256) {
    this.max = max;
    this.cur = [];
    this.state = 0; // 0 data, 1 after IAC, 2 option byte, 3 inside SB, 4 IAC inside SB
    this.afterCr = false;
  }

  feed(chunk) {
    const lines = [];
    for (const b of chunk) {
      if (this.state === 1) {
        if (b === IAC) { this.add(b); this.state = 0; }
        else if (b === SB) this.state = 3;
        else if (b >= 251 && b <= 254) this.state = 2;
        else this.state = 0;
        continue;
      }
      if (this.state === 2) { this.state = 0; continue; }
      if (this.state === 3) { if (b === IAC) this.state = 4; continue; }
      if (this.state === 4) { this.state = b === SE ? 0 : 3; continue; }
      if (b === IAC) { this.state = 1; continue; }

      if (this.afterCr) {
        this.afterCr = false;
        if (b === 10 || b === 0) continue;
      }
      if (b === 13 || b === 10) {
        lines.push(Buffer.from(this.cur));
        this.cur = [];
        this.afterCr = b === 13;
        continue;
      }
      if (b === 0) continue;
      this.add(b);
    }
    return lines;
  }

  add(b) { if (this.cur.length < this.max) this.cur.push(b); }
}
