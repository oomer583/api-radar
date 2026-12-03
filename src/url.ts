// URL normalization (dedupe) and syntactic SSRF validation.
// DNS-level checks live in guard.ts; this file never touches the network.

const TRACKING = /^(utm_|fbclid$|gclid$|ref$|ref_src$)/i;
const BLOCKED_SUFFIXES = ['.localhost', '.local', '.internal', '.lan', '.home.arpa', '.localdomain'];

export type UrlCheck =
  | { ok: true; url: URL; host: string }
  | { ok: false; reason: string };

/** Key used to decide that two list entries are the same API. */
export function normalizeUrlKey(raw: string): string {
  const u = new URL(raw);
  let host = u.hostname.toLowerCase();
  if (host.startsWith('www.')) host = host.slice(4);
  const path = u.pathname.replace(/\/+$/, '');
  const params = [...u.searchParams.entries()]
    .filter(([k]) => !TRACKING.test(k))
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  const query = new URLSearchParams(params).toString();
  return host + path + (query ? '?' + query : '');
}

export function isPrivateIPv4(ip: string): boolean {
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true; // unparseable: unsafe
  const [a, b] = p;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) || // CGNAT
    (a === 169 && b === 254) || // link-local + cloud metadata
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 192 && b === 0) ||
    (a === 198 && (b === 18 || b === 19)) ||
    a >= 224 // multicast + reserved
  );
}

/** True if the address must never be contacted. Unknown formats count as private. */
export function isPrivateIp(ip: string): boolean {
  const l = ip.toLowerCase();
  if (l.includes(':')) {
    const mapped = l.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) return isPrivateIPv4(mapped[1]);
    // Only global unicast (2000::/3) is considered public; everything else is blocked.
    return !/^[23][0-9a-f]{3}:/.test(l);
  }
  return isPrivateIPv4(l);
}

/** Syntactic checks for any URL we may later contact. */
export function validatePublicUrl(raw: string): UrlCheck {
  if (typeof raw !== 'string' || raw.length > 2048) return { ok: false, reason: 'too_long_or_not_string' };
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return { ok: false, reason: 'unparseable' };
  }
  if (u.protocol !== 'https:') return { ok: false, reason: 'https_only' };
  if (u.username || u.password) return { ok: false, reason: 'credentials_in_url' };
  if (u.port !== '' && u.port !== '443') return { ok: false, reason: 'port_not_allowed' };

  const host = u.hostname.toLowerCase();
  if (host.startsWith('[')) return { ok: false, reason: 'ip_literal' };
  // The URL parser rewrites decimal/hex/octal IPv4 forms to dotted quads, so this catches them too.
  if (/^[0-9.]+$/.test(host)) return { ok: false, reason: 'ip_literal' };
  if (host === 'localhost' || !host.includes('.')) return { ok: false, reason: 'not_public_hostname' };
  if (BLOCKED_SUFFIXES.some((s) => host.endsWith(s))) return { ok: false, reason: 'not_public_hostname' };
  return { ok: true, url: u, host };
}
