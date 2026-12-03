// Pre-load triage for third-party hosts: robots.txt plus a keyword scan of the terms page.
// "no_flags" means the automatic checks found nothing. It is NOT legal clearance.
// "review" means a human must read the terms. "deny" means robots.txt disallows us.
// "no_terms" means robots allows us but no terms page could be found at all (not permission, not a ban).

import { guardedRequest, type Deps } from './guard';
import { parseRobots, robotsAllows, type Robots } from './robots';

export const PRODUCT = 'APIRadarBot';
export type Verdict = 'no_flags' | 'review' | 'deny' | 'no_terms';

export interface TriageResult {
  host: string;
  apiUrl: string;
  robots: 'allow' | 'deny' | 'none' | 'error';
  tosUrl: string | null;
  hits: string[];
  verdict: Verdict;
  note: string;
}

export const TOS_FALLBACK_PATHS = ['/terms', '/tos', '/terms-of-service', '/terms-of-use', '/terms.html', '/legal', '/terms-and-conditions', '/developers/terms-of-use', '/developers/terms', '/docs/terms', '/api/terms', '/policies/terms', '/usage-policy', '/api-terms'];
// wider than TOS_LINK: also usage / fair-use / rate-limit / policy pages found on the API docs page
const POLICY_LINK = /terms|\btos\b|legal|acceptable[- ]use|usage|fair[- ]use|policy|policies|licen[sc]e|conditions|rate[- ]?limit/i;
export function extractPolicyLinks(html: string, base: string, max = 4): string[] {
  const re = /<a\s[^>]*href=["']([^"'#][^"']*)["'][^>]*>([\s\S]*?)<\/a>/gi;
  const out: string[] = [];
  const baseUrl = new URL(base);
  for (const m of html.matchAll(re)) {
    const label = m[2].replace(/<[^>]*>/g, ' ');
    if (!POLICY_LINK.test(m[1] + ' ' + label) || /privacy|cookie/i.test(m[1] + ' ' + label)) continue;
    let u: URL;
    try {
      u = new URL(m[1], baseUrl);
    } catch {
      continue;
    }
    if (u.protocol !== 'https:' || u.hostname !== baseUrl.hostname) continue;
    const link = u.origin + u.pathname;
    if (!out.includes(link)) out.push(link);
    if (out.length >= max) break;
  }
  return out;
}
const TOS_LINK = /terms|\btos\b|legal|acceptable[- ]use|api[- ]?(policy|license|terms)|conditions/i;

export function extractTosLink(html: string, base: string): string | null {
  const re = /<a\s[^>]*href=["']([^"'#][^"']*)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let fallback: string | null = null;
  const baseUrl = new URL(base);
  for (const m of html.matchAll(re)) {
    const label = m[2].replace(/<[^>]*>/g, ' ');
    if (!TOS_LINK.test(m[1] + ' ' + label)) continue;
    let u: URL;
    try {
      u = new URL(m[1], baseUrl);
    } catch {
      continue;
    }
    if (u.protocol !== 'https:' || u.hostname !== baseUrl.hostname) continue;
    if (/terms/i.test(m[1] + ' ' + label)) return u.toString();
    fallback ??= u.toString();
  }
  return fallback;
}

const ACTIVITY = /(scrap|crawl|spider|automat|\bbots?\b|robot|monitor|high[- ]volume|rate[- ]limit|bulk)/gi;
const PROHIBIT = /(prohibit|forbid|not\s+(be\s+)?(permitted|allowed)|may\s+not|must\s+not|shall\s+not|do\s+not|don't|cannot|\bno\b)/i;

/** Snippets where an automation-related word sits near a prohibition. For a human to read. */
export function scanTerms(html: string): string[] {
  const text = html
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]*>/g, ' ')
    .replace(/\s+/g, ' ');
  const hits: string[] = [];
  for (const m of text.matchAll(ACTIVITY)) {
    const i = m.index ?? 0;
    const window = text.slice(Math.max(0, i - 100), i + 100);
    if (PROHIBIT.test(window)) {
      const snip = window.trim().slice(0, 160);
      if (!hits.includes(snip)) hits.push(snip);
    }
    if (hits.length >= 5) break;
  }
  return hits;
}

export interface TriageOptions {
  sleep?: (ms: number) => Promise<void>;
  gapMs?: number;
}

export async function triageHost(host: string, apiUrl: string, deps: Deps, opts: TriageOptions = {}): Promise<TriageResult> {
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const gap = opts.gapMs ?? 1000; // one request per second per host
  const out: TriageResult = { host, apiUrl, robots: 'error', tosUrl: null, hits: [], verdict: 'review', note: '' };

  // 1. robots.txt (always fetchable)
  let rules: Robots | null = null;
  try {
    const r = await guardedRequest(`https://${host}/robots.txt`, 'GET', { ...deps, robotsAllows: async () => true });
    if (r.kind === 'refused') {
      out.note = `robots.txt refused: ${r.reason}`;
      return out;
    }
    if (r.status === 200 && r.body !== undefined) {
      rules = parseRobots(r.body);
      const path = new URL(apiUrl).pathname || '/';
      if (!robotsAllows(rules, PRODUCT, path)) {
        out.robots = 'deny';
        out.verdict = 'deny';
        out.note = 'robots.txt disallows the API path';
        return out;
      }
      out.robots = 'allow';
    } else if (r.status >= 400 && r.status < 500) {
      out.robots = 'none';
    } else {
      out.note = `robots.txt status ${r.status}`;
      return out;
    }
  } catch (e) {
    out.note = `robots.txt error: ${(e as Error).message}`;
    return out;
  }

  const depsWithRobots: Deps = { ...deps, robotsAllows: async (_h, p) => (rules ? robotsAllows(rules, PRODUCT, p) : true) };

  // 2. homepage -> terms link -> keyword scan
  try {
    await sleep(gap);
    const home = await guardedRequest(`https://${host}/`, 'GET', depsWithRobots);
    if (home.kind === 'refused') {
      out.note = `homepage refused: ${home.reason}`;
      return out;
    }
    if (home.status !== 200 || home.body === undefined) {
      out.note = `homepage status ${home.status}`;
      return out;
    }
    let tos = extractTosLink(home.body, home.finalUrl);
    let t: Awaited<ReturnType<typeof guardedRequest>> | null = null;
    if (tos) {
      await sleep(gap);
      t = await guardedRequest(tos, 'GET', depsWithRobots);
    } else {
      // no link on the homepage: try the usual paths (at most 7 more requests, 1 per second)
      for (const path of TOS_FALLBACK_PATHS) {
        await sleep(gap);
        const c = await guardedRequest(`https://${host}${path}`, 'GET', depsWithRobots);
        if (c.kind !== 'refused' && c.status === 200 && c.body !== undefined && /terms|conditions|acceptable use|legal/i.test(c.body) && c.body.length > 800) {
          tos = `https://${host}${path}`;
          t = c;
          break;
        }
      }
      // still nothing: look for a terms / usage / fair-use link on the API docs page itself
      if (!tos && new URL(apiUrl).pathname !== '/') {
        await sleep(gap);
        const docs = await guardedRequest(apiUrl, 'GET', depsWithRobots);
        if (docs.kind !== 'refused' && docs.status === 200 && docs.body !== undefined) {
          for (const link of extractPolicyLinks(docs.body, docs.finalUrl)) {
            await sleep(gap);
            const c = await guardedRequest(link, 'GET', depsWithRobots);
            if (c.kind !== 'refused' && c.status === 200 && c.body !== undefined && c.body.length > 800) {
              tos = link;
              t = c;
              break;
            }
          }
        }
      }
      if (!tos || !t) {
        out.verdict = 'no_terms';
        out.note = 'no terms page found (homepage, common paths and the docs page)';
        return out;
      }
    }
    out.tosUrl = tos;
    if (!t || t.kind === 'refused' || t.status !== 200 || t.body === undefined) {
      out.note = t && t.kind === 'refused' ? `terms refused: ${t.reason}` : `terms status ${t ? t.status : '?'}`;
      return out;
    }
    out.hits = scanTerms(t.body);
    out.verdict = out.hits.length ? 'review' : 'no_flags';
    out.note = out.hits.length ? 'automation wording near a prohibition' : 'robots allow, terms page read, no automatic flags';
    return out;
  } catch (e) {
    out.note = `error: ${(e as Error).message}`;
    return out;
  }
}
