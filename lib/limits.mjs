// Connection caps and a per-address event budget, so a flood can't eat the
// Pi's memory or CPU and can't drown the log.

export class Limiter {
  constructor({ maxConns, maxPerIp, eventsPerIpPerMin, mutedFactor = 20 }) {
    this.maxConns = maxConns;
    this.maxPerIp = maxPerIp;
    this.rate = eventsPerIpPerMin;
    this.mutedFactor = mutedFactor;
    this.total = 0;
    this.live = new Map();    // ip -> open connections
    this.buckets = new Map(); // ip -> { tokens, at }
    this.refusedConns = 0;
    this.suppressedEvents = 0;
  }

  admit(ip) {
    const n = this.live.get(ip) ?? 0;
    if (this.total >= this.maxConns || n >= this.maxPerIp) { this.refusedConns++; return false; }
    this.live.set(ip, n + 1);
    this.total++;
    return true;
  }

  release(ip) {
    const n = this.live.get(ip) ?? 0;
    if (n <= 1) this.live.delete(ip); else this.live.set(ip, n - 1);
    if (n > 0) this.total--;
  }

  // 'full': log and alert. 'muted': over the per-IP budget — still log a
  // minimal line (so a flooder can't hide activity) but do not alert. 'drop':
  // past a hard ceiling (rate * mutedFactor) — counted only, to bound the pipe.
  allowEvent(ip, now = Date.now()) {
    let b = this.buckets.get(ip);
    if (!b) {
      if (this.buckets.size >= 20000) this.buckets.clear();
      b = { tokens: this.rate, at: now };
      this.buckets.set(ip, b);
    }
    b.tokens = Math.min(this.rate, b.tokens + ((now - b.at) * this.rate) / 60000);
    b.at = now;
    if (b.tokens >= 1) { b.tokens -= 1; return 'full'; }
    // Below zero: tokens go negative down to -(rate*mutedFactor); muted while
    // in that band, dropped past it.
    const floor = -this.rate * this.mutedFactor;
    if (b.tokens > floor) { b.tokens -= 1; return 'muted'; }
    this.suppressedEvents++;
    return 'drop';
  }

  // Forget addresses whose budget is full again.
  sweep(now = Date.now()) {
    for (const [ip, b] of this.buckets) {
      if (b.tokens + ((now - b.at) * this.rate) / 60000 >= this.rate) this.buckets.delete(ip);
    }
  }

  // Counts since the last call.
  takeCounts() {
    const c = { conns: this.refusedConns, events: this.suppressedEvents };
    this.refusedConns = 0;
    this.suppressedEvents = 0;
    return c;
  }
}
