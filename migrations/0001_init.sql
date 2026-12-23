-- Graha initial Cloudflare D1 schema.
-- SQLite/D1 booleans are stored as INTEGER (0/1); timestamps are ISO/text values.

CREATE TABLE IF NOT EXISTS app_users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL,
  display_name TEXT NOT NULL,
  account_type TEXT NOT NULL DEFAULT 'seeker' CHECK (account_type IN ('seeker', 'astrologer')),
  role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'developer')),
  is_developer INTEGER NOT NULL DEFAULT 0 CHECK (is_developer IN (0, 1)),
  password_hash TEXT NOT NULL,
  email_verified INTEGER NOT NULL DEFAULT 0 CHECK (email_verified IN (0, 1)),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_login_at TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS app_users_email_lower_uq ON app_users(lower(email));

CREATE TABLE IF NOT EXISTS app_sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS app_sessions_user_idx ON app_sessions(user_id);
CREATE INDEX IF NOT EXISTS app_sessions_expiry_idx ON app_sessions(expires_at);

CREATE TABLE IF NOT EXISTS ai_bots (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  handle TEXT NOT NULL,
  astrology_system TEXT NOT NULL,
  specialty TEXT NOT NULL,
  bio TEXT NOT NULL DEFAULT '',
  is_ai INTEGER NOT NULL DEFAULT 1 CHECK (is_ai IN (0, 1)),
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS graha_profiles (
  user_id TEXT PRIMARY KEY REFERENCES app_users(id) ON DELETE CASCADE,
  sun_sign TEXT,
  moon_sign TEXT,
  ascendant TEXT,
  chart_system TEXT NOT NULL DEFAULT 'Vedic',
  show_astrology INTEGER NOT NULL DEFAULT 0 CHECK (show_astrology IN (0, 1)),
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS graha_questions (
  id TEXT PRIMARY KEY,
  body TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT 'General Astrology',
  author_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS graha_questions_created_at_idx ON graha_questions(created_at);

CREATE TABLE IF NOT EXISTS graha_answers (
  id TEXT PRIMARY KEY,
  question_id TEXT NOT NULL REFERENCES graha_questions(id) ON DELETE CASCADE,
  body TEXT NOT NULL,
  author_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS graha_answers_question_id_idx ON graha_answers(question_id);

CREATE TABLE IF NOT EXISTS graha_trend_events (
  id TEXT PRIMARY KEY,
  topic TEXT NOT NULL,
  event_type TEXT NOT NULL CHECK (event_type IN ('post', 'question', 'like', 'repost')),
  subject_id TEXT NOT NULL,
  actor_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(actor_id, subject_id, topic, event_type)
);

CREATE INDEX IF NOT EXISTS graha_trend_events_recent_idx ON graha_trend_events(created_at DESC);
CREATE INDEX IF NOT EXISTS graha_trend_events_topic_idx ON graha_trend_events(topic, created_at DESC);

-- The developer account is configuration-managed: its sign-in password is a Cloudflare Secret.
INSERT OR IGNORE INTO app_users
  (id, email, display_name, account_type, role, is_developer, password_hash, email_verified)
VALUES
  ('vaani-developer-001', 'developer@vaani.app', 'Graha Developer', 'seeker', 'developer', 1, 'cloudflare-secret-managed', 1);

-- Built-in AI profiles from the app's existing front-end definitions.
INSERT OR IGNORE INTO ai_bots
  (id, name, handle, astrology_system, specialty, bio, is_ai, enabled)
VALUES
  ('mira_ai', 'Mira', 'mira.cosmi', 'Vedic', 'Vedic astrology and dashas', 'AI astrology guide focused on Vedic astrology, dashas and practical chart learning.', 1, 1),
  ('atlas_ai', 'Atlas', 'atlas.cosmi', 'Western', 'Western astrology and synastry', 'AI astrology guide focused on tropical astrology, natal charts and synastry.', 1, 1),
  ('orion_ai', 'Orion', 'orion.transits', 'Vedic', 'Transits and planetary cycles', 'AI astrology guide focused on planetary transits and timing.', 1, 1),
  ('selene_ai', 'Selene', 'selene.moon', 'Western', 'Moon cycles and relationships', 'AI astrology guide focused on lunar cycles, relationships and reflection.', 1, 1),
  ('tara_ai', 'Tara', 'tara.charts', 'Vedic', 'Chart interpretation and learning', 'AI astrology guide focused on chart interpretation and astrology education.', 1, 1);
