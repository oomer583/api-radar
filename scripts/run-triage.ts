// Run on a machine with normal internet access (the home server), NOT in the cloud workspace.
//   npm ci && npm run triage
//   CANDIDATES=data/candidates_2.json REPORT=data/triage_report_2.csv npm run triage
// Reads data/candidates.json, writes data/triage_report.csv. Contacts each host at most
// three times in total (robots.txt, homepage, terms page), one request per second per host.
//
// Known limitation: DNS is checked before the request but fetch() resolves again, so a
// hostile DNS server could still rebind. Fine for this one-off triage of listed hosts;
// the production prober must connect to the pinned, already-checked IP.

import dns from 'node:dns/promises';
import fs from 'node:fs';
import { triageHost, type TriageResult } from '../src/triage';
import type { Deps } from '../src/guard';

const UA = 'APIRadarBot/0.1 (+https://github.com/oomer583/api-radar)';

const deps: Deps = {
  resolve: async (h) => (await dns.lookup(h, { all: true })).map((a) => a.address),
  fetchOnce: async (url, method, { timeoutMs }) => {
    const r = await fetch(url, {
      method,
      redirect: 'manual',
      headers: { 'user-agent': UA, accept: 'text/html,text/plain;q=0.9,*/*;q=0.5' },
      signal: AbortSignal.timeout(timeoutMs),
    });
    let body: string | undefined;
    if (method === 'GET' && r.status === 200) body = (await r.text()).slice(0, 300_000);
    else await r.body?.cancel();
    return { status: r.status, location: r.headers.get('location') ?? undefined, body };
  },
  robotsAllows: async () => true,
  isExcluded: async () => false,
};

type Candidate = { host: string; url: string; name: string; category: string };
const INPUT = process.env.CANDIDATES ?? 'data/candidates.json';
const OUTPUT = process.env.REPORT ?? 'data/triage_report.csv';
const candidates: Candidate[] = JSON.parse(fs.readFileSync(INPUT, 'utf8'));

// one entry per host; the API URL used for the robots path check is the first one listed
const byHost = new Map<string, Candidate>();
for (const c of candidates) if (!byHost.has(c.host)) byHost.set(c.host, c);
const queue = [...byHost.values()];

const results: TriageResult[] = [];
let done = 0;
async function worker() {
  for (;;) {
    const c = queue.shift();
    if (!c) return;
    results.push(await triageHost(c.host, c.url, deps));
    if (++done % 25 === 0) console.log(`${done}/${byHost.size}`);
  }
}
await Promise.all(Array.from({ length: 6 }, worker));

const esc = (s: string) => `"${s.replace(/"/g, '""')}"`;
const lines = ['host,verdict,robots,tos_url,note,hits,api_url'];
for (const r of results.sort((a, b) => a.verdict.localeCompare(b.verdict) || a.host.localeCompare(b.host)))
  lines.push([r.host, r.verdict, r.robots, r.tosUrl ?? '', r.note, r.hits.join(' || '), r.apiUrl].map(esc).join(','));
fs.writeFileSync(OUTPUT, lines.join('\n') + '\n');

const tally: Record<string, number> = {};
for (const r of results) tally[r.verdict] = (tally[r.verdict] ?? 0) + 1;
console.log('done', tally, '-> ' + OUTPUT);
