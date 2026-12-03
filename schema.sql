-- API Radar: D1 (SQLite) schema, v1
-- Times are ISO-8601 UTC text. Apply with: wrangler d1 execute radar --file=schema.sql

PRAGMA foreign_keys = ON;

-- Where a record came from (license must be verified before ingesting)
CREATE TABLE IF NOT EXISTS sources (
  id               INTEGER PRIMARY KEY,
  name             TEXT NOT NULL UNIQUE,          -- e.g. 'public-apis'
  url              TEXT NOT NULL,
  license          TEXT NOT NULL,                 -- e.g. 'MIT'
  license_verified INTEGER NOT NULL DEFAULT 0 CHECK (license_verified IN (0,1)),
  last_fetched_at  TEXT
);

CREATE TABLE IF NOT EXISTS categories (
  slug TEXT PRIMARY KEY,
  name TEXT NOT NULL
);

-- One row per unique API (deduped by url_key)
CREATE TABLE IF NOT EXISTS apis (
  id                   INTEGER PRIMARY KEY,
  slug                 TEXT NOT NULL UNIQUE,
  name                 TEXT NOT NULL,
  description          TEXT NOT NULL CHECK (length(description) <= 280), -- plain text only
  url                  TEXT NOT NULL,             -- https only, validated by the door
  url_key              TEXT NOT NULL UNIQUE,      -- normalized host+path, used for dedupe
  probe_url            TEXT CHECK (probe_url IS NULL OR probe_url LIKE 'https://%'), -- real endpoint the prober calls (url is often a docs page)
  host                 TEXT NOT NULL,
  category             TEXT NOT NULL REFERENCES categories(slug),
  auth_type            TEXT NOT NULL DEFAULT 'unknown'
                         CHECK (auth_type IN ('none','apikey','oauth','unknown')),
  https                INTEGER NOT NULL DEFAULT 1 CHECK (https IN (0,1)),
  cors                 TEXT NOT NULL DEFAULT 'unknown'
                         CHECK (cors IN ('yes','no','unknown')),

  -- lifecycle: pending -> active -> degraded -> deprecated -> removed
  status               TEXT NOT NULL DEFAULT 'pending'
                         CHECK (status IN ('pending','active','degraded','deprecated','removed')),
  -- probing permission, separate from health
  probe_status         TEXT NOT NULL DEFAULT 'ok'
                         CHECK (probe_status IN ('ok','blocked','robots_denied','opted_out')),
  consecutive_failures INTEGER NOT NULL DEFAULT 0,
  last_checked_at      TEXT,
  last_ok_at           TEXT,
  degraded_at          TEXT,   -- kept here so lifecycle survives probe_log cleanup
  deprecated_at        TEXT,
  removed_at           TEXT,
  replaced_by          INTEGER REFERENCES apis(id),  -- alternatives for 410 Gone responses
  created_at           TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);
CREATE INDEX IF NOT EXISTS idx_apis_status   ON apis(status);
CREATE INDEX IF NOT EXISTS idx_apis_category ON apis(category, status);
CREATE INDEX IF NOT EXISTS idx_apis_host     ON apis(host);

-- Which sources listed this API (multi-source merge)
CREATE TABLE IF NOT EXISTS api_sources (
  api_id     INTEGER NOT NULL REFERENCES apis(id) ON DELETE CASCADE,
  source_id  INTEGER NOT NULL REFERENCES sources(id),
  source_ref TEXT,
  PRIMARY KEY (api_id, source_id)
);

-- Daily probe results; only the last 30 days are kept (chunked cleanup)
CREATE TABLE IF NOT EXISTS probe_log (
  id          INTEGER PRIMARY KEY,
  api_id      INTEGER NOT NULL REFERENCES apis(id) ON DELETE CASCADE,
  checked_at  TEXT NOT NULL,
  attempt     INTEGER NOT NULL DEFAULT 1 CHECK (attempt IN (1,2)),  -- one retry max, transient errors only
  method      TEXT NOT NULL CHECK (method IN ('GET','HEAD','OPTIONS')),
  status_code INTEGER,
  latency_ms  INTEGER,
  outcome     TEXT NOT NULL
                CHECK (outcome IN ('ok','slow','timeout','conn_error','http_5xx','http_4xx',
                                   'auth_required','blocked','robots_denied','skipped')),
  error       TEXT
);
CREATE INDEX IF NOT EXISTS idx_probe_api_time ON probe_log(api_id, checked_at);
CREATE INDEX IF NOT EXISTS idx_probe_time     ON probe_log(checked_at);
-- Cleanup (run in a loop until 0 rows change, ~1000 rows per pass):
--   DELETE FROM probe_log WHERE id IN (
--     SELECT id FROM probe_log WHERE checked_at < datetime('now','-30 days') LIMIT 1000);

-- Single-row heartbeat: if the prober host was offline, results are 'unverified', not 'failed'
CREATE TABLE IF NOT EXISTS heartbeat (
  id            INTEGER PRIMARY KEY CHECK (id = 1),
  last_run_at   TEXT,
  last_run_ok   INTEGER CHECK (last_run_ok IN (0,1)),
  apis_probed   INTEGER
);
INSERT OR IGNORE INTO heartbeat (id) VALUES (1);

-- Hosts that must never be probed (owner asked, or permanently blocked)
CREATE TABLE IF NOT EXISTS exclusions (
  host       TEXT PRIMARY KEY,
  reason     TEXT NOT NULL CHECK (reason IN ('owner_request','blocked','robots_denied','tos')),
  note       TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

-- Volunteer submissions (moderation queue). No IP or personal data stored;
-- rate limiting is done at Cloudflare (Turnstile + rate rule), not in this table.
CREATE TABLE IF NOT EXISTS submissions (
  id          INTEGER PRIMARY KEY,
  url         TEXT NOT NULL,
  name        TEXT NOT NULL,
  description TEXT NOT NULL CHECK (length(description) <= 280),
  category    TEXT,
  status      TEXT NOT NULL DEFAULT 'pending'
                CHECK (status IN ('pending','approved','rejected')),
  reject_reason TEXT,
  created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
  reviewed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_sub_status ON submissions(status, created_at);
