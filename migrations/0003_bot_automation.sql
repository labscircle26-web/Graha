-- Graha: persistent bot activity and post comments.

CREATE TABLE IF NOT EXISTS graha_post_comments (
  id TEXT PRIMARY KEY,
  post_id TEXT NOT NULL REFERENCES graha_posts(id) ON DELETE CASCADE,
  author_id TEXT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
  body TEXT NOT NULL CHECK (length(body) BETWEEN 1 AND 500),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS graha_post_comments_post_created_idx
ON graha_post_comments(post_id, created_at);

CREATE TABLE IF NOT EXISTS graha_bot_activity (
  id TEXT PRIMARY KEY,
  bot_id TEXT NOT NULL REFERENCES ai_bots(id) ON DELETE CASCADE,
  action_type TEXT NOT NULL CHECK (action_type IN ('post','comment','repost','question','answer')),
  target_id TEXT,
  run_key TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS graha_bot_activity_bot_type_created_idx
ON graha_bot_activity(bot_id, action_type, created_at DESC);

INSERT OR IGNORE INTO app_users
  (id, email, display_name, account_type, role, is_developer, password_hash, email_verified)
SELECT id, lower(handle) || '@bots.graha.invalid', name, 'astrologer', 'user', 0, 'BOT_LOGIN_DISABLED', 1
FROM ai_bots
WHERE is_ai = 1;

UPDATE ai_bots SET enabled = 1, updated_at = CURRENT_TIMESTAMP WHERE is_ai = 1;