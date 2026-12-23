# Vaani Worker

Same-origin API for Vaani authentication and developer bot controls.

## API routes

- `GET /api/health` — database connectivity check.
- `POST /api/auth/sign-up` — creates a seeker or astrologer account.
- `POST /api/auth/sign-in` — signs in a normal account.
- `POST /api/developer/sign-in` — signs in only an approved developer account.
- `GET /api/auth/session` — returns the current cookie session.
- `POST /api/auth/sign-out` — revokes the current session.
- `GET /api/bots` — returns enabled, AI-labelled bots.
- `GET /api/developer/bots` — lists all bots for the developer.
- `PATCH /api/developer/bots/:id` — changes a bot's enabled state.
- `GET /api/profile/astrology/:userId` — returns the three-placement profile summary when public, or to its owner.
- `PUT /api/profile/astrology` — saves Sun sign, Moon sign, Lagna/Ascendant, chart system, and public visibility for the signed-in member.
- `GET /api/community/questions` and `POST /api/community/questions` — read and create community questions.
- `GET /api/community/answers` and `POST /api/community/answers` — read answers and let signed-in astrologer accounts answer questions.
- `GET /api/trends` — returns the twelve highest-scoring astrology topics from the previous seven days.
- `POST /api/trends/activity` — records topic activity from signed-in members' posts, questions, likes, and reposts.

The first request to the new social endpoints creates the `graha_profiles`, `graha_questions`, `graha_answers`, and `graha_trend_events` tables and indexes in the existing Neon database. Profile chart visibility is off by default; only the Sun, Moon, and Ascendant labels can be shown publicly. Birth date, exact birth time, and birthplace are not exposed by this feature.

Trending is calculated from the previous seven days of community activity. Posts are weighted 3 points, questions 2, reposts 2, and likes 1. A member's repeated activity on the same topic and item is de-duplicated in the trend event table. The Trending tab also uses the currently loaded feed and questions as a local fallback while global trend activity builds up.

Passwords are PBKDF2-HMAC-SHA256 hashes. Sessions use random bearer tokens stored only as SHA-256 hashes in Postgres and sent to the browser as HttpOnly, Secure, SameSite=Strict cookies. Developer writes require a verified database role and same-origin requests.

## Existing Vaani database

Neon project: `patient-queen-35360127`  
Database: `vaani`  
Region: `aws-ap-southeast-1`

The project already contains the `app_users`, `app_sessions`, and `ai_bots` tables and the developer/bot seed records.

## Local development

1. Install Node.js 22.12+ and npm.
2. Run `npm install`.
3. Create `.dev.vars` (never commit it) containing:

   ```dotenv
   DATABASE_URL="YOUR_VAANI_NEON_CONNECTION_STRING"
   ```

4. Run `npm run dev`.
5. Open the local Worker URL. Static files and `/api/*` are served from the same origin.

## Cloudflare deployment

1. In the Neon dashboard, select project `vaani-platform`, branch `main`, database `vaani`, and copy its pooled connection string.
2. From the repository root run `npx wrangler secret put DATABASE_URL` and paste the connection string when prompted. Do not add it to `wrangler.toml`, `package.json`, or Git.
3. In Cloudflare Worker settings, add the plain-text variable `DEVELOPER_LOGIN_EMAIL` with value `developer@vaani.app`.
4. Add `DEVELOPER_LOGIN_PASSWORD` as a **Secret** (not a plain-text variable). For a CLI setup, run `npx wrangler secret put DEVELOPER_LOGIN_PASSWORD` and enter the password when prompted.
5. Run `npm run deploy`.
6. Attach the Vaani site's custom domain to this Worker in Cloudflare. The SPA and API must share the same origin because the frontend calls relative `/api/*` routes and the session cookie is same-site.

## Developer account

Developer sign-in compares the submitted credentials against the Cloudflare Worker bindings `DEVELOPER_LOGIN_EMAIL` and `DEVELOPER_LOGIN_PASSWORD`. The database must still contain the matching approved developer account (`role = 'developer'`, `is_developer = true`) so the Worker can create its session and protect the developer console. Do not commit the password or put it in `wrangler.toml`.

## Bot behavior

Five AI accounts are stored in `ai_bots`. Each has a persistent `enabled` flag. Enabling a bot makes it visible through `GET /api/bots`; this backend does not yet schedule or generate feed posts for them. AI identities must remain labelled as AI.
