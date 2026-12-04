// What each fake service says, and what it records.
//
// Every reply is fixed text from this file. Nothing a client sends is ever
// echoed back, interpreted as a command, written to disk or passed to a
// program: it is only cut down to printable ASCII and recorded. No login
// ever succeeds, so no client ever gets past the first prompt.

import { LineReader } from '../lib/telnet.mjs';
import { clean } from '../lib/text.mjs';

export const SSH_BANNER = 'SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n';
const FTP_BANNER = '220 FTP server ready.\r\n';
const VNC_BANNER = 'RFB 003.008\n';
// A plausible nginx-looking 401, so a casual scan does not instantly read it
// as a honeypot. Still fixed text: nothing the client sends shapes it.
function http401() {
  return 'HTTP/1.1 401 Unauthorized\r\n' +
    'Server: nginx\r\n' +
    `Date: ${new Date().toUTCString()}\r\n` +
    'Content-Type: text/html\r\n' +
    'WWW-Authenticate: Basic realm="Router"\r\n' +
    'Content-Length: 0\r\nConnection: close\r\n\r\n';
}

const RTSP_401 = 'RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\nWWW-Authenticate: Basic realm="IP Camera"\r\n\r\n';
const REDIS_NOAUTH = '-NOAUTH Authentication required.\r\n';
const REDIS_WRONGPASS = '-WRONGPASS invalid username-password pair or user is disabled.\r\n';

// MySQL speaks first: a fixed version-10 greeting. Whatever login comes back
// gets a fixed "access denied" (error 1045), which never names the user.
function mysqlPacket(seq, payload) {
  const h = Buffer.alloc(4);
  h.writeUIntLE(payload.length, 0, 3);
  h[3] = seq;
  return Buffer.concat([h, payload]);
}
export const MYSQL_GREETING = mysqlPacket(0, Buffer.concat([
  Buffer.from([0x0a]), Buffer.from('8.0.36\0', 'latin1'),
  Buffer.from([0x0b, 0, 0, 0]),                   // connection id
  Buffer.from('Hx3!kQ9z\0', 'latin1'),            // scramble, part 1, and filler
  Buffer.from([0x01, 0x82]),                      // capabilities (low): long password, 4.1 protocol, secure connection
  Buffer.from([0x21, 0x02, 0x00]),                // charset, status
  Buffer.from([0x08, 0x00]),                      // capabilities (high): plugin auth
  Buffer.from([21]), Buffer.alloc(10),
  Buffer.from('p7Lr2mWq8eTy\0', 'latin1'),        // scramble, part 2
  Buffer.from('mysql_native_password\0', 'latin1'),
]));
const MYSQL_DENIED = mysqlPacket(2, Buffer.concat([Buffer.from([0xff, 0x15, 0x04]), Buffer.from('#28000Access denied', 'latin1')]));

// MQTT: refuse the CONNECT with "not authorized" in the client's version.
const MQTT_REFUSED = { 5: Buffer.from([0x20, 0x03, 0x00, 0x87, 0x00]), other: Buffer.from([0x20, 0x02, 0x00, 0x05]) };

// Reads an MQTT CONNECT packet. Returns null while more bytes are needed,
// { bad: true } for anything malformed, else the fields we record. Every
// read is bounds-checked; nothing here is ever acted on.
export function parseMqttConnect(buf) {
  if (buf.length < 2) return null;
  if ((buf[0] & 0xf0) !== 0x10) return { bad: true };
  let len = 0, mult = 1, i = 1;
  for (;;) {
    if (i >= buf.length) return null;
    if (i > 4) return { bad: true };
    len += (buf[i] & 127) * mult;
    mult *= 128;
    if (!(buf[i++] & 128)) break;
  }
  if (buf.length < i + len) return null;
  const p = buf.subarray(i, i + len);
  let o = 0;
  const need = (k) => { if (o + k > p.length) throw new RangeError('short'); };
  const byte = () => { need(1); return p[o++]; };
  const str = () => { need(2); const k = p.readUInt16BE(o); o += 2; need(k); const s = p.subarray(o, o + k); o += k; return s; };
  const skipProps = () => {
    let n = 0, m = 1;
    for (let j = 0; j < 4; j++) { const b = byte(); n += (b & 127) * m; m *= 128; if (!(b & 128)) break; }
    need(n); o += n;
  };
  try {
    str(); // protocol name
    const level = byte();
    const flags = byte();
    need(2); o += 2; // keep-alive
    if (level === 5) skipProps();
    const id = str();
    if (flags & 0x04) { if (level === 5) skipProps(); str(); str(); } // will topic and message
    const user = flags & 0x80 ? str() : null;
    const pass = flags & 0x40 ? str() : null;
    return { level, id, user, pass };
  } catch {
    return { bad: true };
  }
}

// Runs one connection. Calls done(record) exactly once when it closes.
export function runSession(sock, { role, svc, lport }, limits, done) {
  const started = Date.now();
  const raw = [];
  let rawLen = 0;
  let n = 0;
  let finished = false;
  const rec = { role, svc, lport, creds: [], ident: undefined };
  const field = (buf) => clean(buf, limits.field);

  const finish = () => {
    if (finished) return;
    finished = true;
    clearTimeout(idle);
    const out = { role, svc, lport, ms: Date.now() - started, n };
    if (rawLen) out.data = clean(Buffer.concat(raw), limits.data);
    if (rec.ident !== undefined) out.ident = rec.ident;
    if (rec.creds.length) out.creds = rec.creds;
    done(out);
  };
  const end = (text) => { if (!sock.destroyed) sock.end(text); };
  const say = (text) => { if (!sock.destroyed && sock.writable) sock.write(text); };

  let idle = null;
  const bumpIdle = () => {
    clearTimeout(idle);
    idle = setTimeout(() => sock.destroy(), limits.idleMs);
  };

  sock.setTimeout(limits.sessionMs[role], () => sock.destroy());
  sock.on('error', () => {});
  sock.on('close', finish);

  const lines = new LineReader(limits.field);
  let wantPass = false;
  let user = Buffer.alloc(0);
  let httpBuf = '';
  let bin = Buffer.alloc(0);
  let redisWant = 0;
  let redisNeedLen = false;
  let redisArgs = [];

  const handlers = {
    redis(line) {
      const s = line.toString('latin1');
      if (redisWant > 0) {
        // Inside a "*N" array: "$len" lines frame each argument.
        if (redisNeedLen) { redisNeedLen = false; if (s[0] === '$') return; }
        redisArgs.push(line);
        redisNeedLen = true;
        if (--redisWant > 0) return;
      } else if (/^\*[1-9]\d{0,2}$/.test(s)) {
        redisWant = Number(s.slice(1)); redisNeedLen = true; redisArgs = [];
        return;
      } else {
        redisArgs = s.split(' ').filter(Boolean).map((x) => Buffer.from(x, 'latin1'));
        if (!redisArgs.length) return;
      }
      const cmd = redisArgs[0].toString('latin1').toUpperCase();
      if (cmd === 'AUTH' && redisArgs.length >= 2) {
        const [u, p] = redisArgs.length >= 3 ? [redisArgs[1], redisArgs[2]] : [Buffer.from('default'), redisArgs[1]];
        rec.creds.push({ u: field(u), p: field(p) });
        if (rec.creds.length >= limits.maxCreds) end(REDIS_WRONGPASS); else say(REDIS_WRONGPASS);
        return;
      }
      if (cmd === 'QUIT') { end('+OK\r\n'); return; }
      say(REDIS_NOAUTH);
    },
    telnet(line) {
      if (!wantPass) { user = line; wantPass = true; say('Password: '); return; }
      rec.creds.push({ u: field(user), p: field(line) });
      wantPass = false;
      if (rec.creds.length >= limits.maxCreds) end('\r\nLogin incorrect\r\n');
      else say('\r\nLogin incorrect\r\nlogin: ');
    },
    ftp(line) {
      const s = line.toString('latin1');
      const arg = line.subarray(5);
      if (/^USER /i.test(s)) { user = arg; say('331 Password required.\r\n'); return; }
      if (/^PASS /i.test(s)) {
        rec.creds.push({ u: field(user), p: field(arg) });
        if (rec.creds.length >= limits.maxCreds) end('530 Login incorrect.\r\n');
        else say('530 Login incorrect.\r\n');
        return;
      }
      if (/^QUIT/i.test(s)) { end('221 Goodbye.\r\n'); return; }
      say('530 Please login with USER and PASS.\r\n');
    },
    ssh(line) {
      if (rec.ident === undefined) rec.ident = field(line);
      sock.destroy();
    },
  };

  sock.on('data', (chunk) => {
    n += chunk.length;
    if (rawLen < limits.data) { raw.push(chunk.subarray(0, limits.data - rawLen)); rawLen += Math.min(chunk.length, limits.data - rawLen); }
    if (n > limits.maxInBytes) { sock.destroy(); return; }

    if (svc === 'http' || svc === 'rtsp') {
      httpBuf += chunk.toString('latin1');
      const head = httpBuf.indexOf('\r\n\r\n');
      if (head >= 0 || httpBuf.length >= 2048) {
        const headers = httpBuf.slice(0, head >= 0 ? head : undefined);
        const auth = /^authorization:\s*basic\s+([A-Za-z0-9+/=]{1,400})\s*$/im.exec(headers);
        if (auth) {
          const pair = Buffer.from(auth[1], 'base64');
          const colon = pair.indexOf(0x3a);
          if (colon >= 0) rec.creds.push({ u: field(pair.subarray(0, colon)), p: field(pair.subarray(colon + 1)) });
        }
        const digest = /^authorization:\s*digest\s.*?\busername="([^"\r\n]{0,200})"/im.exec(headers);
        if (digest) rec.creds.push({ u: field(Buffer.from(digest[1], 'latin1')), p: '(digest)' });
        end(svc === 'rtsp' ? RTSP_401 : http401());
      }
      return;
    }

    if (svc === 'mysql') {
      bin = Buffer.concat([bin, chunk]);
      if (bin.length >= 4 && bin.length >= 4 + bin.readUIntLE(0, 3)) {
        const pl = bin.subarray(4, 4 + bin.readUIntLE(0, 3));
        if (pl.length > 32) {
          const z = pl.indexOf(0, 32);
          const name = pl.subarray(32, z < 0 ? pl.length : z);
          if (name.length) rec.ident = 'user ' + clean(name, limits.field - 5);
        }
        end(MYSQL_DENIED);
      } else bumpIdle();
      return;
    }

    if (svc === 'mqtt') {
      bin = Buffer.concat([bin, chunk]);
      const m = parseMqttConnect(bin);
      if (!m) { bumpIdle(); return; }
      if (m.bad) { sock.destroy(); return; }
      if (m.id.length) rec.ident = 'client ' + clean(m.id, limits.field - 7);
      if (m.user || m.pass) rec.creds.push({ u: field(m.user ?? Buffer.alloc(0)), p: field(m.pass ?? Buffer.alloc(0)) });
      end(MQTT_REFUSED[m.level] ?? MQTT_REFUSED.other);
      return;
    }

    const h = handlers[svc];
    if (h) {
      for (const line of lines.feed(chunk)) { if (!sock.destroyed) h(line); }
      return;
    }
    // smb, rdp, vnc: record the first bytes, close once the client goes quiet.
    bumpIdle();
  });

  if (svc === 'telnet') say('login: ');
  else if (svc === 'ftp') say(FTP_BANNER);
  else if (svc === 'vnc') say(VNC_BANNER);
  else if (svc === 'ssh') say(SSH_BANNER);
  else if (svc === 'mysql') say(MYSQL_GREETING);
}
