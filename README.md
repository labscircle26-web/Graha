# Graha Worker

Cloudflare Worker and Cloudflare D1 backend for the Graha astrology community.

## API routes

- `GET /api/health` — D1 database connectivity check.
- `POST /api/auth/sign-up` — creates a seeker or astrologer account.
- `POST /api/auth/firebase/session` — verifies a Firebase ID token and creates the Vaani app session.
- `GET /api/firebase/config` — exposes the public Firebase Web App configuration to the browser.
- `GET/PUT /api/developer/firebase/config` — reads or saves Firebase Web App settings (developer only).
- `GET /api/developer/firebase/test` — tests Firebase API-key reachability and the Google/email-password provider states (developer only).
- `POST /api/auth/sign-in` — signs in a normal account.
- `POST /api/developer/sign-in` — signs in the approved developer account using Cloudflare secrets.
- `GET /api/auth/session` — returns the current cookie session.
- `POST /api/auth/sign-out` — revokes the current session.
- `GET /api/bots` — returns enabled, AI-labelled bots.
- `GET /api/developer/bots` — lists all bots for the developer.
- `PATCH /api/developer/bots/:id` — changes a bot's enabled state.
- `GET /api/profile/astrology/:userId` — returns the three-placement profile summary when public, or to its owner.
- `PUT /api/profile/astrology` — saves Sun sign, Moon sign, Lagna/Ascendant, chart system, and public visibility.
- `GET /api/community/questions` and `POST /api/community/questions` — read and create community questions.
- `GET /api/community/answers` and `POST /api/community/answers` — read answers and let signed-in astrologer accounts answer questions.
- `GET /api/trends` — returns the twelve highest-scoring astrology topics from the previous seven days.
- `POST /api/trends/activity` — records topic activity from posts, questions, likes, and reposts.

## Cloudflare D1 setup

1. Create the D1 database:
   ```bash
   npx wrangler d1 create graha-db
   ```
2. Copy the returned database ID into `wrangler.toml`, replacing `REPLACE_WITH_D1_DATABASE_ID`.
3. Apply the schema and seed records:
   ```bash
   npx wrangler d1 migrations apply graha-db --remote
   ```
4. Add Worker bindings/secrets in Cloudflare:
   - D1 binding: variable name `DB`, database `graha-db` (Wrangler config already declares this binding).
   - Plain variable `DEVELOPER_LOGIN_EMAIL` = `developer@vaani.app`.
   - Secret `DEVELOPER_LOGIN_PASSWORD` = your chosen developer password.
5. Deploy:
   ```bash
   npm install
   npm run deploy
   ```

The D1 binding replaces Neon at runtime. The Worker no longer reads `DATABASE_URL` and the Neon client dependency has been removed.

## Data migration note

The first D1 migration creates the tables, seeds the approved developer account, and seeds the five built-in AI bot profiles. It does **not** copy existing member accounts, sessions, astrology profiles, community questions/answers, trend events, or saved bot enabled/disabled preferences from the old Neon database. Those records remain untouched in Neon. Do not delete the old Neon project until any required data has been exported and imported into D1. Sessions are intentionally not portable and users will need to sign in again.

## Firebase Authentication setup

Firebase Authentication is the identity provider for new Google and email/password accounts. Vaani keeps its existing D1 account/profile data and creates its own HttpOnly app session after the Worker verifies the Firebase ID token.

1. Apply the new D1 migration:
   ```bash
   npx wrangler d1 migrations apply graha-db --remote
   ```
2. In the Firebase console, create or select the project and add a **Web App**. Copy its Web API key, Project ID, Auth domain, and App ID.
3. In Firebase Authentication → Sign-in method, enable **Email/Password** and **Google**. Set a support email for Google sign-in.
4. In Firebase Authentication → Settings → Authorized domains, add the exact domain used by the deployed Vaani app (for example, your production custom domain and any preview domain used for testing).
5. Sign into Vaani using the Developer account. Open Developer → Firebase Authentication, paste the four required Web App values (Measurement ID is optional), and choose **Save Firebase settings**.
6. Choose **Test Firebase connection**. It reports whether the API key is accepted and whether Google and Email/Password providers are enabled.
7. Test the user experience: create an account with email/password, verify the email using the message Firebase sends, then sign in; also test Continue with Google. Google uses a popup on desktop and redirect on mobile.

The Web API key and Web App IDs are public client configuration values, not service-account secrets. Do not paste a service-account private key into the Developer panel or commit it to GitHub. Passwords are handled by Firebase; the Worker verifies Firebase ID-token signatures and the project/expiry/issuer/email-verification claims before linking the Firebase UID to D1. Existing Vaani password accounts can continue using the legacy sign-in path until they are linked to Firebase.

## Security

Passwords for normal member accounts are stored as PBKDF2-HMAC-SHA256 hashes. Developer sign-in compares the submitted values against Cloudflare Worker bindings `DEVELOPER_LOGIN_EMAIL` and `DEVELOPER_LOGIN_PASSWORD`, then checks that the corresponding D1 account has developer privileges. Never commit passwords or database credentials.

Sessions use random bearer tokens stored only as SHA-256 hashes in D1 and sent to the browser as HttpOnly, Secure, SameSite=Strict cookies.
