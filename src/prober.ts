// One probe attempt against one API, through the guard. No retry logic here: the runner
// does the retry pass after every API had its first attempt.

import { guardedRequest, type Deps } from './guard';
import { classify, type Outcome } from './policy';

export interface Attempt {
  outcome: Outcome | 'robots_denied' | 'skipped';
  countsAsFailure: boolean;
  status?: number;
  latencyMs?: number;
  error?: string;
}

export async function probeOnce(
  url: string,
  deps: Deps,
  now: () => number = Date.now,
  timeoutMs = 10_000,
): Promise<Attempt> {
  const t0 = now();
  try {
    const g = await guardedRequest(url, 'GET', deps, { timeoutMs });
    const latencyMs = now() - t0; // overall, incl. robots + DNS + rate-limit waits
    if (g.kind === 'refused') {
      if (g.reason === 'robots_denied') return { outcome: 'robots_denied', countsAsFailure: false, error: g.reason };
      return { outcome: 'skipped', countsAsFailure: false, error: g.reason };
    }
    // Judge speed by the request itself, not by waits we imposed on ourselves.
    const reqMs = g.elapsedMs ?? latencyMs;
    const c = classify({ status: g.status, latencyMs: reqMs });
    return { ...c, status: g.status, latencyMs: reqMs };
  } catch (e) {
    const name = (e as { name?: string })?.name ?? '';
    const error = name === 'TimeoutError' || name === 'AbortError' ? 'timeout' : 'conn_error';
    const c = classify({ error });
    return { ...c, latencyMs: now() - t0, error: String((e as Error)?.message ?? e).slice(0, 200) };
  }
}
