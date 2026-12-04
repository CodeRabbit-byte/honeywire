// Health warnings, so a broken honeypot does not look like a quiet one.
//
//   sensor silent   no message from the sensor for 15 minutes (it sends a
//                   heartbeat every 5), and a note when it comes back
//   pipe losses     the sensor had to drop lines (at most every 6 hours)
//   bad lines       lines on the pipe failed the checks: something other
//                   than the sensor may be writing to it (every 6 hours)
//   internet quiet  internet hits were seen before, but none for 24 hours:
//                   the router forward or the public address may have changed

import { isLan } from '../lib/net.mjs';

const MIN = 60000, HOUR = 60 * MIN;

export class Health {
  constructor(state = {}, startedAt = Date.now()) {
    this.s = {
      lastSensorAt: null, lastWanAt: null, silentSince: null, beats: false,
      lossAlertAt: 0, badAlertAt: 0, wanQuietAlertAt: 0,
      ...state,
    };
    this.startedAt = startedAt;
    this.lost = 0;
    this.bad = {};
  }

  state() { return this.s; }

  // Any accepted message from the sensor.
  onMessage(ev, now) {
    const out = [];
    this.s.lastSensorAt = now;
    if (ev.k === 'beat') this.s.beats = true;
    if (this.s.silentSince) {
      out.push(`**Honeypot:** the sensor is sending again (it was silent for ${Math.round((now - this.s.silentSince) / MIN)} minutes).`);
      this.s.silentSince = null;
    }
    if (ev.k === 'drop' && ev.lost) this.lost += ev.lost;
    if (ev.k === 'hit' && ev.role === 'wan' && !isLan(ev.ip)) this.s.lastWanAt = now;
    return out;
  }

  onRejected(reason, n = 1) { this.bad[reason] = (this.bad[reason] ?? 0) + n; }

  tick(now) {
    const out = [];
    const since = this.s.lastSensorAt ?? this.startedAt;
    // Only a sensor that sends heartbeats can be judged silent.
    if (this.s.beats && !this.s.silentSince && now - since > 15 * MIN && now - this.startedAt > 15 * MIN) {
      this.s.silentSince = since;
      out.push('**Honeypot warning:** no message from the sensor for 15 minutes. It may have stopped: run `status.cmd`, then `root.cmd` if the sensor is not active.');
    }
    if (this.lost && now - this.s.lossAlertAt > 6 * HOUR) {
      out.push(`**Honeypot warning:** the sensor dropped ${this.lost} line${this.lost === 1 ? '' : 's'} because the pipe was full or the collector was not reading.`);
      this.lost = 0;
      this.s.lossAlertAt = now;
    }
    const bad = Object.entries(this.bad);
    if (bad.length && now - this.s.badAlertAt > 6 * HOUR) {
      const total = bad.reduce((a, [, n]) => a + n, 0);
      const list = bad.map(([k, n]) => `${k} ${n}`).join(', ');
      out.push(`**Honeypot warning:** ${total} line${total === 1 ? '' : 's'} on the pipe failed the checks (${list}).` +
        (this.bad.mac || this.bad.format ? ' Something other than the sensor may be writing to it.' : ''));
      this.bad = {};
      this.s.badAlertAt = now;
    }
    if (this.s.lastWanAt && now - this.s.lastWanAt > 24 * HOUR && now - this.s.wanQuietAlertAt > 24 * HOUR) {
      out.push('**Honeypot warning:** no internet hits for 24 hours. Bots never stop, so the router forward (22 to 2222, 23 to 2323) or the public address has probably changed.');
      this.s.wanQuietAlertAt = now;
    }
    return out;
  }
}
