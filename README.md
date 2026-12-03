# API Radar

A merged, continuously verified catalog of open APIs, queryable by AI agents over MCP.

Status: early work for GenHacks 2026. Not usable yet.

## What exists so far
- `schema.sql` — D1 (SQLite) schema: APIs, probe log, heartbeat, exclusions, submissions
- `src/url.ts` — URL normalization (dedupe) and SSRF-safe URL validation
- `src/guard.ts` — the only way the prober may contact a third-party host
- `src/policy.ts` — probe outcome classification and the one-retry rule
- `src/text.ts` — plain-text description sanitizer (max 280 characters)
- `test/` — acceptance tests (`npm test`)

## Probing rules
GET, HEAD and OPTIONS only. Once a day, one request per second per host at most,
robots.txt respected. A 403 or 429 means we stop for the day. No bypassing blocks,
no proxies. Owners can ask to be excluded and will be.

## License
MIT. See `LICENSE` and `NOTICE`.
