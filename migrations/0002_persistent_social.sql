-- Graha persistent member profiles and social feed data.
-- Apply this to the existing graha-db D1 database before deploying the app update.

CREATE TABLE IF NOT EXISTS graha_member_profiles (
  user_id TEXT PRIMARY KEY REFERENCES app_users(id) ON DELETE CASCADE,
  handle TEXT NOT NULL,
  profile_json TEXT NOT NULL DEFAULT '{}',
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE UNIQUE INDEX IF NOT EXISTS graha_member_profiles_handle_uq
ON graha_member_profiles(lower(handle));

CREATE TABLE IF NOT EXISTS graha_posts (
  id TEXT PRIMARY KEY,
  author_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
  body TEXT NOT NULL,
  tags_json TEXT NOT NULL DEFAULT '[]',
  forecast INTEGER NOT NULL DEFAULT 0 CHECK (forecast IN (0, 1)),
  thread_id TEXT,
  thread_part INTEGER,
  thread_total INTEGER,
  quote_post_id TEXT REFERENCES graha_posts(id) ON DELETE SET NULL,
  images_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS graha_posts_created_at_idx
ON graha_posts(created_at DESC);

CREATE INDEX IF NOT EXISTS graha_posts_author_idx
ON graha_posts(author_id, created_at DESC);

CREATE TABLE IF NOT EXISTS graha_post_likes (
  post_id TEXT NOT NULL REFERENCES graha_posts(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (post_id, user_id)
);

CREATE TABLE IF NOT EXISTS graha_post_reposts (
  post_id TEXT NOT NULL REFERENCES graha_posts(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (post_id, user_id)
);
