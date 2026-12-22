-- ShieldCheck Relational Database Schema v2 (SQLite)
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

-- Users & authentication
CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  name          TEXT    NOT NULL,
  email         TEXT    NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT    NOT NULL,
  role          TEXT    NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
  created_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

-- Server-side authenticated sessions (token stored hashed with SHA-256)
CREATE TABLE IF NOT EXISTS sessions (
  token_hash  TEXT    PRIMARY KEY,
  user_id     INTEGER NOT NULL,
  expires_at  TEXT    NOT NULL,
  created_at  TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

-- Dynamic threat detection rules managed by admins
CREATE TABLE IF NOT EXISTS threat_rules (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  rule_key    TEXT    NOT NULL UNIQUE,
  category    TEXT    NOT NULL CHECK (category IN ('phishing', 'url', 'arrest', 'malware', 'internship', 'scholarship', 'notice', 'qr')),
  severity    TEXT    NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  weight      INTEGER NOT NULL CHECK (weight BETWEEN 1 AND 60),
  title       TEXT    NOT NULL,
  explanation TEXT    NOT NULL,
  pattern     TEXT    NOT NULL,
  is_active   INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
  is_system   INTEGER NOT NULL DEFAULT 0 CHECK (is_system IN (0, 1)),
  created_by  INTEGER,
  created_at  TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at  TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_rules_active ON threat_rules(is_active, category);

-- Known threat intelligence indicators (blocklist / allowlist)
CREATE TABLE IF NOT EXISTS known_indicators (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  indicator_type TEXT    NOT NULL CHECK (indicator_type IN ('domain', 'url', 'keyword', 'phone')),
  value          TEXT    NOT NULL UNIQUE COLLATE NOCASE,
  reputation     TEXT    NOT NULL DEFAULT 'malicious' CHECK (reputation IN ('malicious', 'suspicious', 'safe')),
  category       TEXT    NOT NULL DEFAULT 'phishing' CHECK (category IN ('phishing', 'url', 'arrest', 'malware', 'internship', 'scholarship', 'notice', 'qr')),
  notes          TEXT    NOT NULL DEFAULT '',
  source         TEXT    NOT NULL DEFAULT 'admin',
  created_by     INTEGER,
  created_at     TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_indicators_type_val ON known_indicators(indicator_type, value);

-- Uploaded evidence images & screenshots (metadata in SQLite, bytes in data/uploads/)
CREATE TABLE IF NOT EXISTS uploads (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  stored_name   TEXT    NOT NULL UNIQUE,
  original_name TEXT    NOT NULL,
  mime_type     TEXT    NOT NULL CHECK (mime_type IN ('image/png', 'image/jpeg', 'image/webp', 'image/gif')),
  size_bytes    INTEGER NOT NULL CHECK (size_bytes > 0 AND size_bytes <= 5242880),
  purpose       TEXT    NOT NULL DEFAULT 'scan',
  user_id       INTEGER,
  client_id     TEXT,
  created_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_uploads_created ON uploads(created_at DESC);

-- Persisted threat scans (includes general, internship, scholarship, notice, qr)
CREATE TABLE IF NOT EXISTS scans (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id           INTEGER,
  client_id         TEXT,
  content_text      TEXT    NOT NULL,
  score             INTEGER NOT NULL CHECK (score BETWEEN 0 AND 100),
  level             TEXT    NOT NULL CHECK (level IN ('low', 'medium', 'high', 'critical')),
  verdict           TEXT    NOT NULL,
  summary           TEXT    NOT NULL,
  phishing_score    INTEGER NOT NULL DEFAULT 0,
  url_score         INTEGER NOT NULL DEFAULT 0,
  arrest_score      INTEGER NOT NULL DEFAULT 0,
  malware_score     INTEGER NOT NULL DEFAULT 0,
  internship_score  INTEGER NOT NULL DEFAULT 0,
  scholarship_score INTEGER NOT NULL DEFAULT 0,
  notice_score      INTEGER NOT NULL DEFAULT 0,
  qr_score          INTEGER NOT NULL DEFAULT 0,
  findings_json     TEXT    NOT NULL DEFAULT '[]',
  highlights_json   TEXT    NOT NULL DEFAULT '[]',
  urls_json         TEXT    NOT NULL DEFAULT '[]',
  actions_json      TEXT    NOT NULL DEFAULT '[]',
  source            TEXT    NOT NULL DEFAULT 'web',
  image_id          INTEGER,
  created_at        TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
  FOREIGN KEY (image_id) REFERENCES uploads(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_user ON scans(user_id);
CREATE INDEX IF NOT EXISTS idx_scans_client ON scans(client_id);
CREATE INDEX IF NOT EXISTS idx_scans_level ON scans(level);

-- Normalized findings table for relational analytics queries
CREATE TABLE IF NOT EXISTS scan_findings (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id      INTEGER NOT NULL,
  category     TEXT    NOT NULL CHECK (category IN ('phishing', 'url', 'arrest', 'malware', 'internship', 'scholarship', 'notice', 'qr')),
  severity     TEXT    NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  weight       INTEGER NOT NULL,
  title        TEXT    NOT NULL,
  matched_text TEXT    NOT NULL DEFAULT '',
  FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_scan_findings_scan ON scan_findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_scan_findings_title ON scan_findings(title);
CREATE INDEX IF NOT EXISTS idx_scan_findings_cat ON scan_findings(category);

-- Community scam reports with moderation workflow
CREATE TABLE IF NOT EXISTS scam_reports (
  id               INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id          INTEGER,
  client_id        TEXT,
  scan_id          INTEGER,
  category         TEXT    NOT NULL CHECK (category IN ('phishing', 'url', 'arrest', 'malware', 'internship', 'scholarship', 'notice', 'qr', 'other')),
  channel          TEXT    NOT NULL DEFAULT 'SMS / WhatsApp',
  suspected_sender TEXT    NOT NULL DEFAULT '',
  suspected_url    TEXT    NOT NULL DEFAULT '',
  description      TEXT    NOT NULL,
  risk_score       INTEGER NOT NULL DEFAULT 0,
  status           TEXT    NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'verified', 'rejected')),
  reviewer_notes   TEXT    NOT NULL DEFAULT '',
  reviewed_by      INTEGER,
  image_id         INTEGER,
  created_at       TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at       TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
  FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE SET NULL,
  FOREIGN KEY (reviewed_by) REFERENCES users(id) ON DELETE SET NULL,
  FOREIGN KEY (image_id) REFERENCES uploads(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_reports_status ON scam_reports(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_reports_cat ON scam_reports(category);

-- Quiz question bank
CREATE TABLE IF NOT EXISTS quiz_questions (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  channel       TEXT    NOT NULL,
  sample_text   TEXT    NOT NULL,
  options_json  TEXT    NOT NULL,
  correct_index INTEGER NOT NULL,
  explanation   TEXT    NOT NULL,
  sort_order    INTEGER NOT NULL DEFAULT 0
);

-- Persisted quiz attempts
CREATE TABLE IF NOT EXISTS quiz_attempts (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id         INTEGER,
  client_id       TEXT,
  score           INTEGER NOT NULL,
  total_questions INTEGER NOT NULL,
  percentage      INTEGER NOT NULL,
  answers_json    TEXT    NOT NULL DEFAULT '[]',
  created_at      TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_quiz_attempts_created ON quiz_attempts(created_at DESC);

-- College Cybersecurity Challenge mission bank
CREATE TABLE IF NOT EXISTS challenge_scenarios (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  title         TEXT    NOT NULL,
  category      TEXT    NOT NULL,
  difficulty    TEXT    NOT NULL CHECK (difficulty IN ('Easy', 'Medium', 'Hard')),
  xp_points     INTEGER NOT NULL DEFAULT 100,
  channel       TEXT    NOT NULL,
  scenario_text TEXT    NOT NULL,
  hint          TEXT    NOT NULL DEFAULT '',
  options_json  TEXT    NOT NULL,
  correct_index INTEGER NOT NULL,
  explanation   TEXT    NOT NULL,
  sort_order    INTEGER NOT NULL DEFAULT 0
);

-- College Cybersecurity Challenge leaderboard attempts
CREATE TABLE IF NOT EXISTS challenge_attempts (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id         INTEGER,
  client_id       TEXT,
  player_name     TEXT    NOT NULL,
  department      TEXT    NOT NULL DEFAULT 'General',
  score           INTEGER NOT NULL,
  total_missions  INTEGER NOT NULL,
  percentage      INTEGER NOT NULL,
  total_xp        INTEGER NOT NULL,
  best_streak     INTEGER NOT NULL DEFAULT 0,
  elapsed_sec     INTEGER NOT NULL DEFAULT 0,
  badge           TEXT    NOT NULL,
  created_at      TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_challenge_leaderboard ON challenge_attempts(total_xp DESC, elapsed_sec ASC);
