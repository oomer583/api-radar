// How one probe result is classified, and when a retry is allowed.

export type Outcome =
  | 'ok'
  | 'slow'
  | 'timeout'
  | 'conn_error'
  | 'http_5xx'
  | 'http_4xx'
  | 'auth_required'
  | 'blocked';

export const SLOW_MS = 5000;

export interface ProbeInput {
  status?: number;
  latencyMs?: number;
  error?: 'timeout' | 'conn_error';
}

export function classify(i: ProbeInput): { outcome: Outcome; countsAsFailure: boolean } {
  if (i.error) return { outcome: i.error, countsAsFailure: true };
  const s = i.status ?? 0;
  if (s >= 200 && s < 400) {
    return (i.latencyMs ?? 0) > SLOW_MS
      ? { outcome: 'slow', countsAsFailure: false }
      : { outcome: 'ok', countsAsFailure: false };
  }
  if (s === 401) return { outcome: 'auth_required', countsAsFailure: false };
  // 403 cannot be told apart from "needs a key" by status alone, so it is treated as a
  // refusal: stop for the day, never push, never count it against the API.
  if (s === 403 || s === 429) return { outcome: 'blocked', countsAsFailure: false };
  if (s === 408) return { outcome: 'timeout', countsAsFailure: true };
  if (s >= 500) return { outcome: 'http_5xx', countsAsFailure: true };
  return { outcome: 'http_4xx', countsAsFailure: true };
}

const TRANSIENT: Outcome[] = ['timeout', 'conn_error', 'http_5xx'];

/** One retry only, only for transient failures, never after a refusal. */
export function shouldRetry(outcome: Outcome, attempt: number): boolean {
  return attempt === 1 && TRANSIENT.includes(outcome);
}
