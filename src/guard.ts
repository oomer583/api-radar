// The only way the prober is allowed to touch a third-party host.
// All I/O is injected so the rules can be tested without a network.

import { validatePublicUrl, isPrivateIp } from './url';

export const ALLOWED_METHODS = ['GET', 'HEAD', 'OPTIONS'] as const;
export const MAX_REDIRECTS = 3;
const REDIRECT_STATUS = new Set([301, 302, 303, 307, 308]);

export interface Deps {
  /** All A/AAAA addresses for a hostname. */
  resolve: (host: string) => Promise<string[]>;
  /** One request, no automatic redirect following. */
  fetchOnce: (
    url: string,
    method: string,
    init: { timeoutMs: number },
  ) => Promise<{ status: number; location?: string; body?: string; elapsedMs?: number }>;
  robotsAllows: (host: string, path: string) => Promise<boolean>;
  isExcluded: (host: string) => Promise<boolean>;
}

export type GuardResult =
  | { kind: 'refused'; reason: string }
  | { kind: 'response'; status: number; finalUrl: string; redirects: number; body?: string; elapsedMs?: number };

const refuse = (reason: string): GuardResult => ({ kind: 'refused', reason });

export async function guardedRequest(
  rawUrl: string,
  method: string,
  deps: Deps,
  opts: { timeoutMs: number } = { timeoutMs: 10_000 },
): Promise<GuardResult> {
  const m = method.toUpperCase();
  if (!(ALLOWED_METHODS as readonly string[]).includes(m)) return refuse('method_not_allowed');

  let current = rawUrl;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const v = validatePublicUrl(current);
    if (!v.ok) return refuse(hop === 0 ? 'invalid_url' : 'unsafe_redirect');

    if (await deps.isExcluded(v.host)) return refuse('excluded');

    const addrs = await deps.resolve(v.host);
    if (addrs.length === 0 || addrs.some(isPrivateIp)) return refuse('private_address');

    if (!(await deps.robotsAllows(v.host, v.url.pathname))) return refuse('robots_denied');

    const res = await deps.fetchOnce(v.url.toString(), m, opts);
    if (REDIRECT_STATUS.has(res.status) && res.location) {
      if (hop === MAX_REDIRECTS) return refuse('too_many_redirects');
      current = new URL(res.location, v.url).toString();
      continue;
    }
    return { kind: 'response', status: res.status, finalUrl: v.url.toString(), redirects: hop, body: res.body, elapsedMs: res.elapsedMs };
  }
  return refuse('too_many_redirects');
}
