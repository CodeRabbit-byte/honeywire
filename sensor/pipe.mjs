// Write-only end of the one-way pipe (a FIFO) to the collector.
//
// The FIFO's permissions let the sensor's user write and nothing else: it
// cannot read from it, so nothing ever flows back. Writes are non-blocking.
// If the collector is not reading or the pipe is full, the line is dropped
// and counted, and the sensor carries on. It refuses to write to anything
// that is not a FIFO.

import fs from 'node:fs';

const { O_WRONLY, O_NONBLOCK } = fs.constants;
const O_NOFOLLOW = fs.constants.O_NOFOLLOW ?? 0;

export class PipeWriter {
  constructor(path) {
    this.path = path;
    this.fd = null;
    this.lost = 0;
    this.retryAt = 0;
  }

  write(line) {
    if (this.fd === null && !this.open()) { this.lost++; return false; }
    const buf = Buffer.from(line, 'latin1');
    try {
      if (fs.writeSync(this.fd, buf) === buf.length) return true;
    } catch (e) {
      if (e.code !== 'EAGAIN') this.close();
    }
    this.lost++;
    return false;
  }

  open() {
    const now = Date.now();
    if (now < this.retryAt) return false;
    try {
      const fd = fs.openSync(this.path, O_WRONLY | O_NONBLOCK | O_NOFOLLOW);
      if (!fs.fstatSync(fd).isFIFO()) { fs.closeSync(fd); throw new Error('not a FIFO'); }
      this.fd = fd;
      return true;
    } catch {
      this.retryAt = now + 5000;
      return false;
    }
  }

  close() {
    if (this.fd !== null) { try { fs.closeSync(this.fd); } catch {} }
    this.fd = null;
    this.retryAt = Date.now() + 1000;
  }

  takeLost() { const n = this.lost; this.lost = 0; return n; }
}
