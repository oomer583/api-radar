// Daily health result -> API state. Pure, so it is testable without a database.
// Lifecycle: pending -> active -> degraded (3 failed days in a row) -> deprecated
// (7 days after degraded) -> removed (30 days after deprecated).

import type { Outcome } from './policy';

export type Status = 'pending' | 'active' | 'degraded' | 'deprecated' | 'removed';
export type ProbeStatus = 'ok' | 'blocked' | 'robots_denied' | 'opted_out';

export interface ApiState {
  status: Status;
  probe_status: ProbeStatus;
  consecutive_failures: number;
  last_checked_at: string | null;
  last_ok_at: string | null;
  degraded_at: string | null;
  deprecated_at: string | null;
  removed_at: string | null;
}

/** The final result of one day (after the optional retry). */
export interface DayResult {
  outcome: Outcome | 'robots_denied' | 'skipped';
  countsAsFailure: boolean;
}

export const DEGRADE_AFTER_FAILED_DAYS = 3;
export const DEPRECATE_AFTER_DAYS = 7;
export const REMOVE_AFTER_DAYS = 30;
const DAY_MS = 86_400_000;

const daysSince = (iso: string, now: Date) => (now.getTime() - Date.parse(iso)) / DAY_MS;

export function applyDay(s: ApiState, r: DayResult, now: Date): ApiState {
  const iso = now.toISOString();
  const next: ApiState = { ...s, last_checked_at: iso };
  if (s.status === 'removed') return next; // never revived by a probe

  if (r.outcome === 'robots_denied') return { ...next, probe_status: 'robots_denied' };
  if (r.outcome === 'blocked') return { ...next, probe_status: 'blocked' };
  if (r.outcome === 'skipped') return next;

  if (!r.countsAsFailure) {
    // ok, slow, auth_required: the API is alive
    return {
      ...next,
      probe_status: 'ok',
      status: 'active',
      consecutive_failures: 0,
      last_ok_at: iso,
      degraded_at: null,
      deprecated_at: null,
    };
  }

  next.probe_status = 'ok';
  next.consecutive_failures = s.consecutive_failures + 1;
  if ((next.status === 'pending' || next.status === 'active') && next.consecutive_failures >= DEGRADE_AFTER_FAILED_DAYS) {
    next.status = 'degraded';
    next.degraded_at = iso;
  } else if (next.status === 'degraded' && next.degraded_at && daysSince(next.degraded_at, now) >= DEPRECATE_AFTER_DAYS) {
    next.status = 'deprecated';
    next.deprecated_at = iso;
  } else if (next.status === 'deprecated' && next.deprecated_at && daysSince(next.deprecated_at, now) >= REMOVE_AFTER_DAYS) {
    next.status = 'removed';
    next.removed_at = iso;
  }
  return next;
}
