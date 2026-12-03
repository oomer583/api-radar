import { describe, it, expect } from 'vitest';
import { normalizeUrlKey, validatePublicUrl, isPrivateIp } from '../src/url';
import { sanitizeDescription, MAX_DESCRIPTION } from '../src/text';
import { guardedRequest, type Deps } from '../src/guard';
import { classify, shouldRetry } from '../src/policy';

// ---------- helpers ----------
type Resp = { status: number; location?: string };
function makeDeps(over: Partial<Deps> & { responses?: Record<string, Resp> } = {}) {
  const calls: { url: string; method: string }[] = [];
  const deps: Deps = {
    resolve: over.resolve ?? (async () => ['93.184.216.34']),
    fetchOnce:
      over.fetchOnce ??
      (async (url, method) => {
        calls.push({ url, method });
        return over.responses?.[url] ?? { status: 200 };
      }),
    robotsAllows: over.robotsAllows ?? (async () => true),
    isExcluded: over.isExcluded ?? (async () => false),
  };
  return { deps, calls };
}

// ---------- T1: normalize + dedupe ----------
describe('T1 normalize and dedupe key', () => {
  it('treats http/https, www, case, trailing slash, fragment, tracking params as the same API', () => {
    const variants = [
      'https://api.example.com/v1/',
      'http://API.example.com/v1',
      'https://api.example.com:443/v1#docs',
      'https://api.example.com/v1?utm_source=x&fbclid=1',
    ];
    const keys = new Set(variants.map(normalizeUrlKey));
    expect(keys.size).toBe(1);
    expect([...keys][0]).toBe('api.example.com/v1');
  });

  it('strips a leading www. but keeps other subdomains', () => {
    expect(normalizeUrlKey('https://www.example.com/')).toBe('example.com');
    expect(normalizeUrlKey('https://api.example.com/')).toBe('api.example.com');
  });

  it('keeps meaningful query params, sorted', () => {
    expect(normalizeUrlKey('https://x.io/a?b=2&a=1')).toBe('x.io/a?a=1&b=2');
  });

  it('different paths are different APIs', () => {
    expect(normalizeUrlKey('https://x.io/v1')).not.toBe(normalizeUrlKey('https://x.io/v2'));
  });
});

// ---------- T2: URL validation (syntactic SSRF) ----------
describe('T2 URL validation', () => {
  const bad: [string, string][] = [
    ['http://example.com/', 'plain http'],
    ['ftp://example.com/', 'other scheme'],
    ['https://localhost/', 'localhost'],
    ['https://foo.localhost/', '.localhost'],
    ['https://127.0.0.1/', 'loopback'],
    ['https://2130706433/', 'decimal loopback'],
    ['https://0x7f.1/', 'hex loopback'],
    ['https://10.0.0.5/', '10.x'],
    ['https://172.16.0.1/', '172.16'],
    ['https://172.31.255.255/', '172.31'],
    ['https://192.168.1.1/', '192.168'],
    ['https://169.254.169.254/latest/meta-data', 'cloud metadata'],
    ['https://metadata.google.internal/', 'metadata host'],
    ['https://[::1]/', 'IPv6 loopback'],
    ['https://8.8.8.8/', 'any IP literal'],
    ['https://user:pass@example.com/', 'credentials in URL'],
    ['https://example.com:8443/', 'non-standard port'],
    ['https://intranet/', 'single-label host'],
    ['https://printer.local/', '.local'],
    ['not a url', 'garbage'],
  ];
  for (const [url, why] of bad) {
    it(`rejects ${why}: ${url}`, () => {
      expect(validatePublicUrl(url).ok).toBe(false);
    });
  }

  it('accepts a normal public https URL', () => {
    const r = validatePublicUrl('https://api.github.com/');
    expect(r.ok).toBe(true);
  });

  it('isPrivateIp covers v4 and v6 ranges', () => {
    for (const ip of ['10.1.2.3', '172.20.0.1', '192.168.0.9', '127.0.0.1', '169.254.1.1', '0.0.0.0', '::1', 'fe80::1', 'fc00::1', '::ffff:10.0.0.1'])
      expect(isPrivateIp(ip), ip).toBe(true);
    for (const ip of ['93.184.216.34', '8.8.8.8', '2606:4700:4700::1111'])
      expect(isPrivateIp(ip), ip).toBe(false);
  });
});

// ---------- T3: DNS + redirect SSRF ----------
describe('T3 resolved IPs and redirects', () => {
  it('refuses a public-looking hostname that resolves to a private IP', async () => {
    const { deps, calls } = makeDeps({ resolve: async () => ['10.0.0.5'] });
    const r = await guardedRequest('https://evil.example.com/', 'GET', deps);
    expect(r.kind).toBe('refused');
    expect(calls.length).toBe(0); // never sent
  });

  it('refuses if ANY resolved address is private (DNS rebinding mix)', async () => {
    const { deps } = makeDeps({ resolve: async () => ['93.184.216.34', '127.0.0.1'] });
    const r = await guardedRequest('https://mix.example.com/', 'GET', deps);
    expect(r.kind).toBe('refused');
  });

  it('refuses a redirect to cloud metadata', async () => {
    const { deps } = makeDeps({
      responses: { 'https://a.example.com/': { status: 302, location: 'http://169.254.169.254/latest/meta-data' } },
    });
    const r = await guardedRequest('https://a.example.com/', 'GET', deps);
    expect(r.kind).toBe('refused');
  });

  it('refuses a redirect from https to http', async () => {
    const { deps } = makeDeps({
      responses: { 'https://a.example.com/': { status: 301, location: 'http://b.example.com/' } },
    });
    expect((await guardedRequest('https://a.example.com/', 'GET', deps)).kind).toBe('refused');
  });

  it('follows a safe relative redirect', async () => {
    const { deps } = makeDeps({
      responses: { 'https://a.example.com/old': { status: 301, location: '/new' } },
    });
    const r = await guardedRequest('https://a.example.com/old', 'GET', deps);
    expect(r.kind).toBe('response');
    if (r.kind === 'response') {
      expect(r.status).toBe(200);
      expect(r.finalUrl).toBe('https://a.example.com/new');
    }
  });

  it('refuses more than 3 redirects', async () => {
    const responses: Record<string, Resp> = {};
    for (let i = 0; i < 6; i++) responses[`https://a.example.com/${i}`] = { status: 302, location: `/${i + 1}` };
    const { deps } = makeDeps({ responses });
    expect((await guardedRequest('https://a.example.com/0', 'GET', deps)).kind).toBe('refused');
  });
});

// ---------- T4: description sanitization ----------
describe('T4 description sanitization', () => {
  it('strips HTML tags and control characters', () => {
    const out = sanitizeDescription('<b>Free</b> weather\n\tAPI <script>alert(1)</script>');
    expect(out).not.toMatch(/[<>]/);
    expect(out).not.toMatch(/[\n\t]/);
    expect(out).toContain('Free');
    expect(out).toContain('weather');
  });

  it('removes zero-width and bidi characters used to hide text', () => {
    const out = sanitizeDescription('ok​‮hidden⁦ text');
    expect(out).not.toMatch(/[​-‏‪-‮⁦-⁩]/);
  });

  it('never returns more than 280 characters', () => {
    const out = sanitizeDescription('x'.repeat(1000));
    expect(out.length).toBeLessThanOrEqual(MAX_DESCRIPTION);
  });

  it('collapses whitespace and trims', () => {
    expect(sanitizeDescription('  a   b  \n c ')).toBe('a b c');
  });
});

// ---------- T5: method whitelist, exclusions, robots ----------
describe('T5 method whitelist, exclusions, robots', () => {
  it('refuses methods other than GET/HEAD/OPTIONS', async () => {
    for (const m of ['POST', 'PUT', 'DELETE', 'PATCH', 'TRACE', 'CONNECT']) {
      const { deps, calls } = makeDeps();
      const r = await guardedRequest('https://a.example.com/', m, deps);
      expect(r.kind, m).toBe('refused');
      expect(calls.length).toBe(0);
    }
  });

  it('allows GET, HEAD and OPTIONS', async () => {
    for (const m of ['GET', 'HEAD', 'OPTIONS']) {
      const { deps } = makeDeps();
      expect((await guardedRequest('https://a.example.com/', m, deps)).kind, m).toBe('response');
    }
  });

  it('never contacts an excluded host', async () => {
    const { deps, calls } = makeDeps({ isExcluded: async () => true });
    const r = await guardedRequest('https://a.example.com/', 'GET', deps);
    expect(r.kind).toBe('refused');
    expect(calls.length).toBe(0);
  });

  it('respects robots.txt and reports robots_denied', async () => {
    const { deps, calls } = makeDeps({ robotsAllows: async () => false });
    const r = await guardedRequest('https://a.example.com/', 'GET', deps);
    expect(r.kind).toBe('refused');
    if (r.kind === 'refused') expect(r.reason).toBe('robots_denied');
    expect(calls.length).toBe(0);
  });

  it('checks exclusions and robots again on a redirect to another host', async () => {
    const { deps } = makeDeps({
      responses: { 'https://a.example.com/': { status: 302, location: 'https://b.example.org/' } },
      isExcluded: async (h) => h === 'b.example.org',
    });
    expect((await guardedRequest('https://a.example.com/', 'GET', deps)).kind).toBe('refused');
  });
});

// ---------- T6: outcome classification and retry policy ----------
describe('T6 classification and retry policy', () => {
  it('2xx is ok and not a failure', () => {
    expect(classify({ status: 200, latencyMs: 120 })).toMatchObject({ outcome: 'ok', countsAsFailure: false });
  });

  it('a slow 2xx is "slow", not a failure', () => {
    expect(classify({ status: 200, latencyMs: 8000 })).toMatchObject({ outcome: 'slow', countsAsFailure: false });
  });

  it('401 means alive but needs a key: not a failure', () => {
    expect(classify({ status: 401, latencyMs: 90 })).toMatchObject({ outcome: 'auth_required', countsAsFailure: false });
  });

  it('403 and 429 mean blocked: not a failure, never retried', () => {
    for (const status of [403, 429]) {
      const c = classify({ status, latencyMs: 90 });
      expect(c.outcome).toBe('blocked');
      expect(c.countsAsFailure).toBe(false);
      expect(shouldRetry(c.outcome, 1)).toBe(false);
    }
  });

  it('404/410 count as failure but are not retried', () => {
    for (const status of [404, 410]) {
      const c = classify({ status, latencyMs: 90 });
      expect(c).toMatchObject({ outcome: 'http_4xx', countsAsFailure: true });
      expect(shouldRetry(c.outcome, 1)).toBe(false);
    }
  });

  it('5xx, timeout and connection errors retry exactly once', () => {
    const cases = [classify({ status: 503, latencyMs: 50 }), classify({ error: 'timeout' }), classify({ error: 'conn_error' })];
    for (const c of cases) {
      expect(c.countsAsFailure).toBe(true);
      expect(shouldRetry(c.outcome, 1)).toBe(true);
      expect(shouldRetry(c.outcome, 2)).toBe(false);
    }
  });
});
