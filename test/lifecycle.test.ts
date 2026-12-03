import { describe, it, expect } from 'vitest';
import { applyDay, type ApiState } from '../src/lifecycle';
import { probeOnce } from '../src/prober';
import type { Deps } from '../src/guard';

const base: ApiState = {
  status: 'pending', probe_status: 'ok', consecutive_failures: 0,
  last_checked_at: null, last_ok_at: null, degraded_at: null, deprecated_at: null, removed_at: null,
};
const day = (n: number) => new Date(Date.UTC(2026, 11, 1 + n, 6));
const FAIL = { outcome: 'http_5xx', countsAsFailure: true } as const;
const OK = { outcome: 'ok', countsAsFailure: false } as const;

describe('lifecycle', () => {
  it('first success activates a pending API', () => {
    expect(applyDay(base, OK, day(0)).status).toBe('active');
  });
  it('two failed days do not degrade, the third does', () => {
    let s = applyDay(base, OK, day(0));
    s = applyDay(s, FAIL, day(1)); s = applyDay(s, FAIL, day(2));
    expect(s.status).toBe('active');
    s = applyDay(s, FAIL, day(3));
    expect(s.status).toBe('degraded');
    expect(s.degraded_at).toBe(day(3).toISOString());
  });
  it('a success in between resets the counter', () => {
    let s = applyDay(base, OK, day(0));
    s = applyDay(s, FAIL, day(1)); s = applyDay(s, FAIL, day(2));
    s = applyDay(s, OK, day(3)); s = applyDay(s, FAIL, day(4));
    expect(s.status).toBe('active');
    expect(s.consecutive_failures).toBe(1);
  });
  it('degraded -> deprecated after 7 days -> removed after 30 more', () => {
    let s = applyDay(base, OK, day(0));
    for (let d = 1; d <= 3; d++) s = applyDay(s, FAIL, day(d));
    expect(s.status).toBe('degraded');
    s = applyDay(s, FAIL, day(9));
    expect(s.status).toBe('degraded'); // only 6 days since degraded
    s = applyDay(s, FAIL, day(10));
    expect(s.status).toBe('deprecated');
    s = applyDay(s, FAIL, day(39));
    expect(s.status).toBe('deprecated'); // 29 days
    s = applyDay(s, FAIL, day(40));
    expect(s.status).toBe('removed');
    expect(s.removed_at).not.toBeNull();
  });
  it('recovery clears degraded/deprecated timestamps', () => {
    let s = applyDay(base, OK, day(0));
    for (let d = 1; d <= 3; d++) s = applyDay(s, FAIL, day(d));
    s = applyDay(s, OK, day(4));
    expect(s).toMatchObject({ status: 'active', degraded_at: null, consecutive_failures: 0 });
  });
  it('a removed API is never revived by a probe', () => {
    const r = applyDay({ ...base, status: 'removed' }, OK, day(0));
    expect(r.status).toBe('removed');
  });
  it('blocked / robots_denied / skipped never count as failures', () => {
    let s = applyDay(base, OK, day(0));
    s = applyDay(s, { outcome: 'blocked', countsAsFailure: false }, day(1));
    expect(s).toMatchObject({ probe_status: 'blocked', consecutive_failures: 0, status: 'active' });
    s = applyDay(s, { outcome: 'robots_denied', countsAsFailure: false }, day(2));
    expect(s.probe_status).toBe('robots_denied');
    s = applyDay(s, { outcome: 'skipped', countsAsFailure: false }, day(3));
    expect(s.consecutive_failures).toBe(0);
  });
  it('auth_required counts as alive', () => {
    expect(applyDay(base, { outcome: 'auth_required', countsAsFailure: false }, day(0)).status).toBe('active');
  });
});

const deps = (over: Partial<Deps>): Deps => ({
  resolve: async () => ['93.184.216.34'],
  fetchOnce: async () => ({ status: 200 }),
  robotsAllows: async () => true,
  isExcluded: async () => false,
  ...over,
});

describe('probeOnce', () => {
  it('200 -> ok', async () => {
    expect((await probeOnce('https://a.example/x', deps({}))).outcome).toBe('ok');
  });
  it('thrown TimeoutError -> timeout, counts as failure', async () => {
    const e = Object.assign(new Error('t'), { name: 'TimeoutError' });
    const r = await probeOnce('https://a.example/x', deps({ fetchOnce: async () => { throw e; } }));
    expect(r).toMatchObject({ outcome: 'timeout', countsAsFailure: true });
  });
  it('other throw -> conn_error', async () => {
    const r = await probeOnce('https://a.example/x', deps({ fetchOnce: async () => { throw new Error('ECONNRESET'); } }));
    expect(r.outcome).toBe('conn_error');
  });
  it('robots denial is not a failure and makes no request', async () => {
    let called = false;
    const r = await probeOnce('https://a.example/x', deps({ robotsAllows: async () => false, fetchOnce: async () => { called = true; return { status: 200 }; } }));
    expect(r).toMatchObject({ outcome: 'robots_denied', countsAsFailure: false });
    expect(called).toBe(false);
  });
  it('private address is skipped, never requested', async () => {
    let called = false;
    const r = await probeOnce('https://a.example/x', deps({ resolve: async () => ['10.0.0.5'], fetchOnce: async () => { called = true; return { status: 200 }; } }));
    expect(r.outcome).toBe('skipped');
    expect(called).toBe(false);
  });
  it('403 -> blocked, not a failure', async () => {
    const r = await probeOnce('https://a.example/x', deps({ fetchOnce: async () => ({ status: 403 }) }));
    expect(r).toMatchObject({ outcome: 'blocked', countsAsFailure: false });
  });
});

describe('latency', () => {
  it('slow is judged by the request time, not by our own waits', async () => {
    let t = 0;
    const now = () => t;
    const d = deps({ fetchOnce: async () => { t += 6000; return { status: 200, elapsedMs: 300 }; } });
    const r = await probeOnce('https://a.example/x', d, now);
    expect(r.outcome).toBe('ok');
    expect(r.latencyMs).toBe(300);
  });
  it('a genuinely slow request is slow', async () => {
    const d = deps({ fetchOnce: async () => ({ status: 200, elapsedMs: 6000 }) });
    expect((await probeOnce('https://a.example/x', d)).outcome).toBe('slow');
  });
});
