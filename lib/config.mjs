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
