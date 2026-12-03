// Daily prober. Runs on the home server ("kasa"), never in a Worker.
//   npm run probe            dry run: reads data/candidates.json, writes data/probe_dryrun.json
// Rules (see README): GET only, one request per second per host, robots.txt respected,
// 10 s timeout, one retry pass for transient errors only, never retry 403/429.
// The connection goes to the IP that was checked (pinned), so DNS rebinding cannot swap
// in a private address between the check and the request.

import dns from 'node:dns/promises';
import https from 'node:https';
import fs from 'node:fs';
import { type Deps } from '../src/guard';
import { isPrivateIp } from '../src/url';
import { probeOnce, type Attempt } from '../src/prober';
import { shouldRetry } from '../src/policy';
import { applyDay, type ApiState } from '../src/lifecycle';
import { parseRobots, robotsAllows as robotsRule, type Robots } from '../src/robots';
import { PRODUCT } from '../src/triage';

const UA = `${PRODUCT}/0.1 (+https://github.com/oomer583/api-radar)`;
const GAP_MS = 1000;
const WORKERS = 6;

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const lastHit = new Map<string, number>();
async function throttle(host: string) {
  const wait = (lastHit.get(host) ?? 0) + GAP_MS - Date.now();
  lastHit.set(host, Math.max(Date.now(), (lastHit.get(host) ?? 0) + GAP_MS)); // reserve slot
  if (wait > 0) await sleep(wait);
}

async function resolve(host: string) {
  return (await dns.lookup(host, { all: true })).map((a) => a.address);
}

function pinnedRequest(urlStr: string, method: string, timeoutMs: number, wantBody: boolean) {
  const u = new URL(urlStr);
  return new Promise<{ status: number; location?: string; body?: string; elapsedMs?: number }>(async (resolveP, rejectP) => {
    const t0 = Date.now();
    let addrs: { address: string; family: number }[];
    try {
      addrs = await dns.lookup(u.hostname, { all: true });
    } catch (e) {
      return rejectP(e);
    }
    if (addrs.length === 0 || addrs.some((a) => isPrivateIp(a.address))) return rejectP(new Error('private_address'));
    const pick = addrs[0];
    const req = https.request(
      {
        host: u.hostname, port: 443, path: u.pathname + u.search, method, servername: u.hostname,
        headers: { 'user-agent': UA, accept: '*/*' },
        lookup: (_h, o: any, cb: any) =>
          o && o.all ? cb(null, [{ address: pick.address, family: pick.family }]) : cb(null, pick.address, pick.family),
      },
      (res) => {
        let body = '';
        if (wantBody && res.statusCode === 200) {
          res.setEncoding('utf8');
          res.on('data', (d: string) => { if (body.length < 300_000) body += d; });
          res.on('end', () => { clearTimeout(timer); resolveP({ status: res.statusCode!, body, elapsedMs: Date.now() - t0 }); });
        } else {
          clearTimeout(timer);
          res.destroy();
          resolveP({ status: res.statusCode!, location: res.headers.location, elapsedMs: Date.now() - t0 });
        }
      },
    );
    const timer = setTimeout(() => {
      req.destroy();
      rejectP(Object.assign(new Error('timeout'), { name: 'TimeoutError' }));
    }, timeoutMs);
    req.on('error', (e) => { clearTimeout(timer); rejectP(e); });
    req.end();
  });
}

const robotsCache = new Map<string, Promise<Robots | 'deny'>>();
const robotsWhy = new Map<string, string>(); // host -> why robots said no (for the report)
function loadRobots(host: string) {
  let p = robotsCache.get(host);
  if (!p) {
    p = (async () => {
      try {
        await throttle(host);
        const r = await pinnedRequest(`https://${host}/robots.txt`, 'GET', 10_000, true);
        if (r.status === 200) return parseRobots(r.body ?? '');
        if (r.status === 401 || r.status === 403 || r.status >= 500) { robotsWhy.set(host, `robots.txt unreadable: HTTP ${r.status}`); return 'deny' as const; } // cautious
        return [] as Robots; // 404/410 etc: no rules
      } catch (e) {
        robotsWhy.set(host, `robots.txt unreachable: ${String((e as Error)?.message ?? e).slice(0, 60)}`);
        return 'deny' as const; // cannot read robots.txt -> do not probe today
      }
    })();
    robotsCache.set(host, p);
  }
  return p;
}

const deps: Deps = {
  resolve,
  fetchOnce: async (url, method, { timeoutMs }) => {
    await throttle(new URL(url).hostname);
    return pinnedRequest(url, method, timeoutMs, false);
  },
  robotsAllows: async (host, path) => {
    const r = await loadRobots(host);
    if (r === 'deny') return false;
    const allowed = robotsRule(r, PRODUCT, path);
    if (!allowed) robotsWhy.set(host, `robots.txt disallows ${path}`);
    return allowed;
  },
  isExcluded: async (host) => excluded.has(host),
};

// ---------- data (dry run) ----------
const excluded = new Set<string>();
for (const line of fs.readFileSync('data/decisions.csv', 'utf8').split(/\r?\n/).slice(1).filter(Boolean)) {
  const [host, decision] = line.split(',');
  if (decision === 'EXCLUDE') excluded.add(host);
}
// Every API is probed at its own real endpoint (probe_url), not at its docs page.
type Cand = { url_key: string; url: string; host: string };
const apis: Cand[] = (JSON.parse(fs.readFileSync('data/probe_urls.json', 'utf8')) as { url_key: string; probe_url: string }[]).map((r) => ({
  url_key: r.url_key,
  url: r.probe_url,
  host: new URL(r.probe_url).hostname,
}));
let apisToRun = apis;
const RERUN = process.env.RERUN_NONOK === '1';
if (RERUN) {
  const prev = JSON.parse(fs.readFileSync('data/probe_dryrun.json', 'utf8')) as { url_key: string; attempts: { outcome: string }[] }[];
  const bad = new Set(prev.filter((r) => !['ok', 'slow', 'auth_required'].includes(r.attempts.at(-1)!.outcome)).map((r) => r.url_key));
  apisToRun = apis.filter((a) => bad.has(a.url_key));
}
const byHost = new Map<string, Cand[]>();
for (const a of apisToRun) byHost.set(a.host, [...(byHost.get(a.host) ?? []), a]);

async function pass(items: Cand[]) {
  const groups = new Map<string, Cand[]>();
  for (const a of items) groups.set(a.host, [...(groups.get(a.host) ?? []), a]);
  const queue = [...groups.values()];
  const out = new Map<string, Attempt>();
  await Promise.all(
    Array.from({ length: WORKERS }, async () => {
      for (let g = queue.shift(); g; g = queue.shift()) for (const a of g) out.set(a.url_key, await probeOnce(a.url, deps));
    }),
  );
  return out;
}

const startedAt = new Date();
console.log(`probing ${apisToRun.length} APIs on ${byHost.size} hosts (dry run${RERUN ? ', only previously non-ok' : ''})`);
const first = await pass(apisToRun);
const retry = apisToRun.filter((a) => shouldRetry(first.get(a.url_key)!.outcome as any, 1));
console.log(`retry pass: ${retry.length}`);
if (retry.length) await sleep(30_000); // "after the run": give transient problems time to clear
const second = retry.length ? await pass(retry) : new Map<string, Attempt>();

const fresh: ApiState = {
  status: 'pending', probe_status: 'ok', consecutive_failures: 0,
  last_checked_at: null, last_ok_at: null, degraded_at: null, deprecated_at: null, removed_at: null,
};
const report = apisToRun.map((a) => {
  const final = second.get(a.url_key) ?? first.get(a.url_key)!;
  return { url_key: a.url_key, attempts: [first.get(a.url_key), second.get(a.url_key)].filter(Boolean), state: applyDay(fresh, final, startedAt) };
});
fs.writeFileSync(RERUN ? 'data/probe_dryrun_rerun.json' : 'data/probe_dryrun.json', JSON.stringify(report, null, 2));
const tally: Record<string, number> = {};
for (const r of report) tally[r.state.status + '/' + r.state.probe_status] = (tally[r.state.status + '/' + r.state.probe_status] ?? 0) + 1;
const outcomes: Record<string, number> = {};
for (const r of report) { const o = (r.attempts.at(-1) as Attempt).outcome; outcomes[o] = (outcomes[o] ?? 0) + 1; }
for (const a of apisToRun) {
  const last = (second.get(a.url_key) ?? first.get(a.url_key))!;
  if (!['ok', 'slow', 'auth_required'].includes(last.outcome))
    console.log(`${last.outcome.padEnd(14)} ${a.host} | ${last.status ?? ''} ${robotsWhy.get(a.host) ?? last.error ?? ''}`);
}
console.log('states', tally);
console.log('outcomes', outcomes);
