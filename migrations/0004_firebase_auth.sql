-- Firebase Authentication bridge for Graha.
-- Firebase owns credentials; D1 stores the app account link and public Web App configuration.

ALTER TABLE app_users ADD COLUMN firebase_uid TEXT;
ALTER TABLE app_users ADD COLUMN auth_provider TEXT NOT NULL DEFAULT 'password';

CREATE UNIQUE INDEX IF NOT EXISTS app_users_firebase_uid_uq
  ON app_users(firebase_uid)
  WHERE firebase_uid IS NOT NULL;

CREATE TABLE IF NOT EXISTS firebase_config (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  api_key TEXT NOT NULL,
  auth_domain TEXT NOT NULL,
  project_id TEXT NOT NULL,
  app_id TEXT NOT NULL,
  measurement_id TEXT NOT NULL DEFAULT '',
  updated_by TEXT REFERENCES app_users(id) ON DELETE SET NULL,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
