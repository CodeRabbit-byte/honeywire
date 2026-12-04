// Is an address on a private network (the LAN, loopback or link-local)?
import { isIPv4, isIPv6 } from 'node:net';

export function plainIp(ip) {
  const s = String(ip ?? '');
  return s.startsWith('::ffff:') && isIPv4(s.slice(7)) ? s.slice(7) : s;
}

export function isLan(ip) {
  const s = plainIp(ip);
  if (isIPv4(s)) {
    const [a, b] = s.split('.').map(Number);
    return a === 10 || a === 127 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 169 && b === 254);
  }
  if (isIPv6(s)) {
    const t = s.toLowerCase();
    return t === '::1' || /^fe[89ab]/.test(t) || /^f[cd]/.test(t);
  }
  return false;
}
