-- SurakshaAI SQLite schema v1 (applied by core service from Phase 2)
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('quick','full','custom','usb','scheduled','realtime')),
  started_at TEXT NOT NULL, finished_at TEXT,
  files_scanned INTEGER NOT NULL DEFAULT 0,
  threats_found INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'running'
);

CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY,
  scan_id INTEGER REFERENCES scans(id),
  agent TEXT NOT NULL, kind TEXT NOT NULL,
  target TEXT NOT NULL, sha256 TEXT,
  score INTEGER NOT NULL, verdict TEXT NOT NULL,
  action TEXT NOT NULL, reasons TEXT NOT NULL, -- JSON array
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS quarantine (
  id INTEGER PRIMARY KEY,
  original_path TEXT NOT NULL, vault_path TEXT NOT NULL,
  sha256 TEXT NOT NULL, score INTEGER NOT NULL,
  quarantined_at TEXT NOT NULL, restored_at TEXT, deleted_at TEXT
);

CREATE TABLE IF NOT EXISTS activity (
  id INTEGER PRIMARY KEY, at TEXT NOT NULL,
  level TEXT NOT NULL, message TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY, value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS firewall_rules (
  id INTEGER PRIMARY KEY,
  app_path TEXT NOT NULL, direction TEXT NOT NULL,
  action TEXT NOT NULL CHECK (action IN ('allow','block')),
  created_at TEXT NOT NULL, created_by TEXT NOT NULL DEFAULT 'user'
);

CREATE TABLE IF NOT EXISTS threat_intel (
  id INTEGER PRIMARY KEY,
  indicator TEXT NOT NULL, indicator_type TEXT NOT NULL, -- ip|domain|hash
  source TEXT NOT NULL, fetched_at TEXT NOT NULL, expires_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_intel_indicator ON threat_intel(indicator);
