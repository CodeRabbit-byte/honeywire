// Ports, limits and paths shared by the sensor and the collector.
//
// LAN ports are tripwires: nothing on the home network has a reason to touch
// them, so any connection is worth an alert. ufw lets only the LAN reach them
// and the sensor drops any source that is not a private address.
//
// WAN ports are the internet trap. The router forwards outside port 22 to 2222
// and outside port 23 to 2323. They collect login attempts and never let
// anyone in: there is no shell, no command handling, nothing is executed.

export const LAN_PORTS = [
  { port: 21, svc: 'ftp' },
  { port: 23, svc: 'telnet' },
  { port: 445, svc: 'smb' },
  { port: 3389, svc: 'rdp' },
  { port: 5900, svc: 'vnc' },
  { port: 8080, svc: 'http' },
  // What worms and intruders inside a home network look for next:
  // camera streams, smart-home brokers and databases.
  { port: 554, svc: 'rtsp' },
  { port: 1883, svc: 'mqtt' },
  { port: 3306, svc: 'mysql' },
  { port: 6379, svc: 'redis' },
];

export const WAN_PORTS = [
  { port: 2222, svc: 'ssh' },
  { port: 2323, svc: 'telnet' },
];

export const SERVICES = ['ftp', 'telnet', 'smb', 'rdp', 'vnc', 'http', 'ssh', 'rtsp', 'mqtt', 'mysql', 'redis'];

// Private extra tripwire ports. The list above is public, so someone who has
// read this code could avoid exactly those ports. install-root.sh therefore
// picks a few more for each Pi and keeps them in /etc/honeypot/extra-ports.json
// (root only), which systemd hands to the sensor as a credential. Two come
// from the believable ports below and one is a random high port, so steering
// clear of every port here still is not enough.
export const MAX_EXTRA = 5;
export const EXTRA_POOL = [
  { port: 81, svc: 'http' }, { port: 3000, svc: 'http' }, { port: 5000, svc: 'http' },
  { port: 8000, svc: 'http' }, { port: 8008, svc: 'http' }, { port: 8081, svc: 'http' },
  { port: 8088, svc: 'http' }, { port: 8888, svc: 'http' }, { port: 9000, svc: 'http' },
  { port: 9090, svc: 'http' }, { port: 10000, svc: 'http' }, { port: 2121, svc: 'ftp' },
  { port: 9999, svc: 'telnet' }, { port: 2223, svc: 'telnet' }, { port: 139, svc: 'smb' },
  { port: 3390, svc: 'rdp' }, { port: 5901, svc: 'vnc' }, { port: 8554, svc: 'rtsp' },
  { port: 8883, svc: 'mqtt' }, { port: 3307, svc: 'mysql' }, { port: 33060, svc: 'mysql' },
  { port: 6380, svc: 'redis' },
];
const HIGH_SVCS = ['http', 'telnet', 'ftp', 'redis', 'vnc'];

const taken = () => new Set([22, ...LAN_PORTS.map((p) => p.port), ...WAN_PORTS.map((p) => p.port)]);

// Checks /etc/honeypot/extra-ports.json. Throws on anything unexpected.
export function parseExtraPorts(text) {
  const list = JSON.parse(text);
  if (!Array.isArray(list) || list.length > MAX_EXTRA) throw new Error(`extra ports: a list of at most ${MAX_EXTRA}`);
  const used = taken();
  return list.map((p) => {
    if (!p || typeof p !== 'object' || Object.keys(p).some((k) => k !== 'port' && k !== 'svc')) throw new Error('extra ports: {port, svc} only');
    if (!Number.isInteger(p.port) || p.port < 1 || p.port > 65535 || used.has(p.port)) throw new Error(`extra ports: bad or repeated port ${p.port}`);
    if (!SERVICES.includes(p.svc) || p.svc === 'ssh') throw new Error(`extra ports: unknown service ${p.svc}`);
    used.add(p.port);
    return { port: p.port, svc: p.svc };
  });
}

// Picks two pool ports and one random high port that are free on this Pi.
// rand(n) returns a random integer 0..n-1.
export function pickExtraPorts(inUse, rand) {
  const busy = new Set([...taken(), ...inUse]);
  const pool = EXTRA_POOL.filter((p) => !busy.has(p.port));
  const out = [];
  while (out.length < 2 && pool.length) out.push(...pool.splice(rand(pool.length), 1));
  for (let i = 0; i < 100; i++) {
    const port = 10001 + rand(39000);
    if (!busy.has(port) && !EXTRA_POOL.some((p) => p.port === port)) { out.push({ port, svc: HIGH_SVCS[rand(HIGH_SVCS.length)] }); break; }
  }
  return out;
}

export const LIMITS = {
  maxConns: 128,         // open connections across all ports
  maxPerIp: 4,           // open connections from one address
  sessionMs: { lan: 8000, wan: 20000 },
  idleMs: 3000,          // close a silent-after-talking client sooner
  maxInBytes: 4096,      // bytes read from one connection before cutting it
  maxCreds: 3,           // login attempts recorded per connection
  field: 128,            // characters kept per username, password, client id
  data: 256,             // characters kept of the raw bytes a client sent
  eventsPerIpPerMin: 20, // events one address may produce; the rest are counted only
};

export const FIFO = process.env.HONEYPOT_FIFO || '/run/honeypot/events';
export const KEY_FILE = process.env.HONEYPOT_KEY || '/etc/honeypot/hmac.key';
