import { describe, it, expect } from 'vitest';
import { parseRobots, robotsAllows } from '../src/robots';
import { extractTosLink, extractPolicyLinks, scanTerms, triageHost, PRODUCT } from '../src/triage';
import type { Deps } from '../src/guard';

const allows = (txt: string, path: string, ua = PRODUCT) => robotsAllows(parseRobots(txt), ua, path);

describe('robots.txt', () => {
  it('no rules means allowed', () => expect(allows('', '/api')).toBe(true));
  it('Disallow: / blocks everything for *', () => expect(allows('User-agent: *\nDisallow: /', '/api')).toBe(false));
  it('empty Disallow allows everything', () => expect(allows('User-agent: *\nDisallow:', '/api')).toBe(true));
  it('prefix match', () => {
    const r = 'User-agent: *\nDisallow: /private';
    expect(allows(r, '/private/x')).toBe(false);
    expect(allows(r, '/public')).toBe(true);
  });
  it('longest rule wins, Allow wins a tie', () => {
    const r = 'User-agent: *\nDisallow: /api\nAllow: /api/v1';
    expect(allows(r, '/api/v1/items')).toBe(true);
    expect(allows(r, '/api/v2')).toBe(false);
    expect(allows('User-agent: *\nDisallow: /a\nAllow: /a', '/a')).toBe(true);
  });
  it('a group naming our bot overrides *', () => {
    const r = 'User-agent: *\nDisallow: /\n\nUser-agent: APIRadarBot\nAllow: /';
    expect(allows(r, '/api')).toBe(true);
    expect(allows(r, '/api', 'SomeOtherBot')).toBe(false);
  });
  it('a group naming our bot can also block us only', () => {
    const r = 'User-agent: APIRadarBot\nDisallow: /';
    expect(allows(r, '/x')).toBe(false);
    expect(allows(r, '/x', 'SomeOtherBot')).toBe(true);
  });
  it('wildcards and $ anchors', () => {
    const r = 'User-agent: *\nDisallow: /*.json$';
    expect(allows(r, '/data.json')).toBe(false);
    expect(allows(r, '/data.json?x=1')).toBe(true);
    expect(allows(r, '/data.xml')).toBe(true);
  });
  it('ignores comments and consecutive User-agent lines share a group', () => {
    const r = '# hi\nUser-agent: a\nUser-agent: apiradarbot # us\nDisallow: /x # no\n';
    expect(allows(r, '/x')).toBe(false);
  });
});

describe('terms scanning', () => {
  it('finds a terms link on the same host only', () => {
    const html = '<a href="/pricing">Pricing</a><a href="https://other.com/terms">Terms</a><a href="/legal/terms-of-service">Terms of Service</a>';
    expect(extractTosLink(html, 'https://x.io/')).toBe('https://x.io/legal/terms-of-service');
  });
  it('returns null when there is none', () => expect(extractTosLink('<a href="/blog">Blog</a>', 'https://x.io/')).toBeNull());
  it('flags automation wording near a prohibition', () => {
    const hits = scanTerms('<p>You may not use automated means to scrape the service.</p>');
    expect(hits.length).toBeGreaterThan(0);
  });
  it('does not flag harmless text', () => {
    expect(scanTerms('<p>We love developers. Use the API freely and enjoy.</p>')).toEqual([]);
  });
});

// ---------- triageHost against a fake site ----------
type Site = Record<string, { status: number; body?: string }>;
const fakeDeps = (site: Site): { deps: Deps; hits: string[] } => {
  const hits: string[] = [];
  return {
    hits,
    deps: {
      resolve: async () => ['93.184.216.34'],
      fetchOnce: async (url) => {
        hits.push(url);
        return site[url] ?? { status: 404 };
      },
      robotsAllows: async () => true,
      isExcluded: async () => false,
    },
  };
};
const noSleep = { sleep: async () => {}, gapMs: 0 };

describe('policy links on a docs page', () => {
  it('finds usage and rate-limit links on the same host, skips privacy and other hosts', () => {
    const html = '<a href="/privacy">Privacy</a><a href="/usage-policy">Usage policy</a><a href="https://x.com/terms">Terms</a><a href="/docs/rate-limits">Rate limits</a>';
    expect(extractPolicyLinks(html, 'https://api.io/docs')).toEqual(['https://api.io/usage-policy', 'https://api.io/docs/rate-limits']);
  });
});

describe('triageHost', () => {
  it('no_flags when robots allow and terms are harmless', async () => {
    const { deps } = fakeDeps({
      'https://a.io/robots.txt': { status: 200, body: 'User-agent: *\nAllow: /' },
      'https://a.io/': { status: 200, body: '<a href="/terms">Terms</a>' },
      'https://a.io/terms': { status: 200, body: '<p>Be nice.</p>' },
    });
    const r = await triageHost('a.io', 'https://a.io/api', deps, noSleep);
    expect(r.verdict).toBe('no_flags');
    expect(r.tosUrl).toBe('https://a.io/terms');
  });

  it('deny when robots disallow the API path, and nothing else is fetched', async () => {
    const { deps, hits } = fakeDeps({
      'https://a.io/robots.txt': { status: 200, body: 'User-agent: *\nDisallow: /api' },
    });
    const r = await triageHost('a.io', 'https://a.io/api/v1', deps, noSleep);
    expect(r.verdict).toBe('deny');
    expect(hits).toEqual(['https://a.io/robots.txt']);
  });

  it('review when the terms mention automation near a prohibition', async () => {
    const { deps } = fakeDeps({
      'https://a.io/robots.txt': { status: 404 },
      'https://a.io/': { status: 200, body: '<a href="/terms">Terms</a>' },
      'https://a.io/terms': { status: 200, body: 'Automated access and scraping are prohibited.' },
    });
    const r = await triageHost('a.io', 'https://a.io/api', deps, noSleep);
    expect(r.verdict).toBe('review');
    expect(r.robots).toBe('none');
    expect(r.hits.length).toBeGreaterThan(0);
  });

  it('no_terms (not no_flags) when no terms page can be found anywhere', async () => {
    const { deps, hits } = fakeDeps({
      'https://a.io/robots.txt': { status: 404 },
      'https://a.io/': { status: 200, body: '<a href="/blog">Blog</a>' },
    });
    const r = await triageHost('a.io', 'https://a.io/api', deps, noSleep);
    expect(r.verdict).toBe('no_terms');
    expect(hits.length).toBeLessThanOrEqual(17); // robots + homepage + 14 fallback paths + docs page
  });

  it('follows a usage policy link found on the docs page when homepage and paths have none', async () => {
    const long = 'Usage policy. ' + 'Please be kind to our servers. '.repeat(60);
    const { deps } = fakeDeps({
      'https://a.io/robots.txt': { status: 404 },
      'https://a.io/': { status: 200, body: '<a href="/blog">Blog</a>' },
      'https://a.io/api': { status: 200, body: '<a href="/fair-use">Fair use</a>' },
      'https://a.io/fair-use': { status: 200, body: long },
    });
    const r = await triageHost('a.io', 'https://a.io/api', deps, noSleep);
    expect(r.verdict).toBe('no_flags');
    expect(r.tosUrl).toBe('https://a.io/fair-use');
  });

  it('finds terms at a common path when the homepage has no link, and still scans them', async () => {
    const long = 'Terms of Service. ' + 'Be nice. '.repeat(120);
    const ok = fakeDeps({
      'https://a.io/robots.txt': { status: 404 },
      'https://a.io/': { status: 200, body: '<a href="/blog">Blog</a>' },
      'https://a.io/tos': { status: 200, body: long },
    });
    const r1 = await triageHost('a.io', 'https://a.io/api', ok.deps, noSleep);
    expect(r1.verdict).toBe('no_flags');
    expect(r1.tosUrl).toBe('https://a.io/tos');
    const bad = fakeDeps({
      'https://a.io/robots.txt': { status: 404 },
      'https://a.io/': { status: 200, body: '<a href="/blog">Blog</a>' },
      'https://a.io/terms': { status: 200, body: long + ' You may not use bots to scrape or crawl the service.' },
    });
    expect((await triageHost('a.io', 'https://a.io/api', bad.deps, noSleep)).verdict).toBe('review');
  });

  it('review (never no_flags) when robots.txt fails with 5xx or throws', async () => {
    const f1 = fakeDeps({ 'https://a.io/robots.txt': { status: 503 } });
    expect((await triageHost('a.io', 'https://a.io/api', f1.deps, noSleep)).verdict).toBe('review');
    const f2 = fakeDeps({});
    f2.deps.fetchOnce = async () => {
      throw new Error('boom');
    };
    expect((await triageHost('a.io', 'https://a.io/api', f2.deps, noSleep)).verdict).toBe('review');
  });

  it('never contacts a host that resolves to a private address', async () => {
    const { deps, hits } = fakeDeps({});
    deps.resolve = async () => ['10.0.0.9'];
    const r = await triageHost('a.io', 'https://a.io/api', deps, noSleep);
    expect(r.verdict).toBe('review');
    expect(hits.length).toBe(0);
  });

  it('makes at most three requests per host when the homepage links to terms', async () => {
    const { deps, hits } = fakeDeps({
      'https://a.io/robots.txt': { status: 200, body: '' },
      'https://a.io/': { status: 200, body: '<a href="/terms">Terms</a>' },
      'https://a.io/terms': { status: 200, body: 'ok' },
    });
    await triageHost('a.io', 'https://a.io/api', deps, noSleep);
    expect(hits.length).toBeLessThanOrEqual(3);
  });
});
