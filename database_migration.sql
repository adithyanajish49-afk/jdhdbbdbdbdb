-- XENORA AI session/version metadata migration.
-- The same idempotent DDL is applied by init_db() for existing installations.
CREATE TABLE IF NOT EXISTS xenora_ai_sessions (
  session_id TEXT PRIMARY KEY,
  deployment_id TEXT NOT NULL,
  owner_id INTEGER NOT NULL,
  bot_username TEXT,
  state TEXT NOT NULL DEFAULT 'active',
  conversation_json TEXT NOT NULL DEFAULT '[]',
  editing_status TEXT NOT NULL DEFAULT 'idle',
  backup_location TEXT,
  last_modified TEXT,
  repair_attempts INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  expires_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_xai_owner_state
  ON xenora_ai_sessions(owner_id,state,expires_at);
CREATE TABLE IF NOT EXISTS xenora_ai_versions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  deployment_id TEXT NOT NULL,
  owner_id INTEGER NOT NULL,
  backup_location TEXT NOT NULL,
  created_at TEXT NOT NULL,
  status TEXT NOT NULL
);
