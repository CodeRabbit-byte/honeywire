// The honeypot sensor: LAN tripwire ports plus the internet login trap.
//
// It runs as its own locked-down system user (pi/honeypot-sensor.service):
// no access to /home, no outbound connections (the connect() syscall is
// blocked), read-only filesystem, 160 MB memory cap. Its only output is
// signed text lines written into the one-way FIFO.

import net from 'node:net';
import fs from 'node:fs';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { LAN_PORTS, WAN_PORTS, LIMITS, FIFO, parseExtraPorts } from '../lib/config.mjs';
import { Limiter } from '../lib/limits.mjs';
import { isLan, plainIp } from '../lib/net.mjs';
import { encode } from '../lib/frame.mjs';
import { runSession } from './sessions.mjs';
import { PipeWriter } from './pipe.mjs';

// Opens every port and calls emit(event) for each finished connection.
// Resolves once all ports are listening.
export async function createSensor({ lan = LAN_PORTS, wan = WAN_PORTS, limits = LIMITS, emit, host = '0.0.0.0' }) {
  const limiter = new Limiter(limits);
  const servers = [];
  const listen = (spec, role) => new Promise((resolve, reject) => {
    const server = net.createServer({ pauseOnConnect: false }, (sock) => {
      const ip = plainIp(sock.remoteAddress);
      const rport = sock.remotePort ?? 0;
      if (!ip || (role === 'lan' && !isLan(ip)) || !limiter.admit(ip)) { sock.destroy(); return; }
      runSession(sock, { role, svc: spec.svc, lport: server.address().port }, limits, (rec) => {
        limiter.release(ip);
        const state = limiter.allowEvent(ip);
        if (state === 'full') emit({ k: 'hit', ...rec, ip, rport });
        else if (state === 'muted') emit({ k: 'hit', role: rec.role, svc: rec.svc, lport: rec.lport, ms: rec.ms, n: rec.n, ip, rport, muted: true });
      });
    });
    server.on('error', reject);
    server.listen({ port: spec.port, host }, () => { server.off('error', reject); resolve(server); });
  });
  for (const spec of lan) servers.push(await listen(spec, 'lan'));
  for (const spec of wan) servers.push(await listen(spec, 'wan'));
  const sweep = setInterval(() => limiter.sweep(), 60000);
  sweep.unref();
  return {
    limiter,
    ports: servers.map((s) => s.address().port),
    close: () => { clearInterval(sweep); return Promise.all(servers.map((s) => new Promise((r) => s.close(r)))); },
  };
}

function readKey() {
  const dir = process.env.CREDENTIALS_DIRECTORY;
  if (!dir) throw new Error('no CREDENTIALS_DIRECTORY: run under systemd (LoadCredential=hmac)');
  const key = Buffer.from(fs.readFileSync(path.join(dir, 'hmac'), 'utf8').trim(), 'hex');
  if (key.length !== 32) throw new Error('hmac key must be 64 hex characters');
  return key;
}

// The private extra LAN ports (credential "ports", from
// /etc/honeypot/extra-ports.json). A bad file means base ports only.
function readExtra() {
  try {
    return parseExtraPorts(fs.readFileSync(path.join(process.env.CREDENTIALS_DIRECTORY, 'ports'), 'utf8'));
  } catch (e) {
    console.error('extra ports not used:', e.code ?? e.message);
    return [];
  }
}

async function main() {
  const key = readKey();
  const lan = [...LAN_PORTS, ...readExtra()];
  const pipe = new PipeWriter(FIFO);
  const run = randomBytes(8).toString('hex');
  let seq = 0;
  const send = (ev) => {
    let line = encode(key, { v: 1, run, seq, t: Date.now(), ev });
    if (!line && ev.data !== undefined) {
      const { data, ...rest } = ev;
      line = encode(key, { v: 1, run, seq, t: Date.now(), ev: rest });
    }
    seq++;
    if (line) pipe.write(line); else pipe.lost++;
  };
  const sensor = await createSensor({ lan, emit: send });
  send({ k: 'start', lan: lan.map((p) => p.port), wan: WAN_PORTS.map((p) => p.port) });
  // The journal may be readable by the normal user: no private port numbers.
  console.error(`honeypot sensor up: lan ${LAN_PORTS.map((p) => p.port).join(',')} + ${lan.length - LAN_PORTS.length} private, wan ${WAN_PORTS.map((p) => p.port).join(',')}`);

  setInterval(() => {
    const c = sensor.limiter.takeCounts();
    const lost = pipe.takeLost();
    if (c.conns || c.events || lost) send({ k: 'drop', conns: c.conns, events: c.events, lost });
  }, 60000);

  // Heartbeat, so the collector can tell a quiet day from a dead sensor.
  const born = Date.now();
  setInterval(() => {
    send({ k: 'beat', up: Math.floor((Date.now() - born) / 1000), open: sensor.limiter.total });
  }, 5 * 60000);

  const stop = () => { sensor.close().finally(() => process.exit(0)); setTimeout(() => process.exit(0), 3000).unref(); };
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  main().catch((e) => { console.error('honeypot sensor failed:', e.message); process.exit(1); });
}
