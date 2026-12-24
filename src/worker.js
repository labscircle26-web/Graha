const SESSION_TTL_SECONDS = 60 * 60 * 24 * 30;
const GUEST_SESSION_TTL_SECONDS = 60 * 60 * 24 * 7;
const PBKDF2_ITERATIONS = 310000;
const COOKIE_NAME = 'vaani_session';
const encoder = new TextEncoder();
let firebaseSigningKeys = null;
let firebaseSigningKeysExpiresAt = 0;
let firebaseSigningKeysPromise = null;

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store, private',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'same-origin',
      ...headers
    }
  });
}

async function query(db, parts, ...values) {
  let statement = String(parts[0] || '');
  for (let index = 1; index < parts.length; index++) {
    statement += '?' + String(parts[index] || '');
  }
  const prepared = db.prepare(statement);
  const bound = values.length ? prepared.bind(...values) : prepared;
  const result = await bound.all();
  return result.results || [];
}

function base64url(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function fromBase64url(value) {
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - normalized.length % 4) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

async function sha256Hex(value) {
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(value));
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({
    name: 'PBKDF2',
    salt,
    iterations: PBKDF2_ITERATIONS,
    hash: 'SHA-256'
  }, key, 256);
  return 'pbkdf2_sha256$' + PBKDF2_ITERATIONS + '$' + base64url(salt) + '$' + base64url(new Uint8Array(bits));
}

async function verifyPassword(password, stored) {
  try {
    const [algorithm, iterationText, saltText, digestText] = String(stored || '').split('$');
    const iterations = Number(iterationText);
    if (algorithm !== 'pbkdf2_sha256' || !Number.isInteger(iterations) || iterations < 100000 || iterations > 1000000) return false;
    const salt = fromBase64url(saltText);
    const expected = fromBase64url(digestText);
    const key = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits({
      name: 'PBKDF2',
      salt,
      iterations,
      hash: 'SHA-256'
    }, key, expected.length * 8);
    const actual = new Uint8Array(bits);
    if (actual.length !== expected.length) return false;
    let difference = 0;
    for (let index = 0; index < actual.length; index++) difference |= actual[index] ^ expected[index];
    return difference === 0;
  } catch {
    return false;
  }
}

function readCookie(request, name) {
  const cookie = request.headers.get('Cookie') || '';
  for (const part of cookie.split(';')) {
    const separator = part.indexOf('=');
    if (separator < 0) continue;
    if (part.slice(0, separator).trim() === name) return part.slice(separator + 1).trim();
  }
  return null;
}

function sessionCookie(token, maxAge = SESSION_TTL_SECONDS) {
  return COOKIE_NAME + '=' + token + '; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=' + maxAge;
}

function clearedSessionCookie() {
  return COOKIE_NAME + '=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0';
}

function isSameOrigin(request) {
  const origin = request.headers.get('Origin');
  if (!origin) return false;
  try {
    return new URL(origin).origin === new URL(request.url).origin;
  } catch {
    return false;
  }
}

async function readJson(request, maxLength = 12000) {
  const contentLength = Number(request.headers.get('Content-Length') || 0);
  if (contentLength > maxLength) throw new Error('Request is too large.');
  const text = await request.text();
  if (text.length > maxLength) throw new Error('Request is too large.');
  try {
    return JSON.parse(text || '{}');
  } catch {
    throw new Error('Invalid JSON body.');
  }
}

function isTrue(value) { return value === true || value === 1; }
function guestHandle(email) {
  const value = String(email || '').trim().toLowerCase();
  return /^[a-z0-9._-]+@guest\d{4}$/.test(value) ? value : null;
}
function isGuestUser(user) { return !!(user && (user.isGuest === true || guestHandle(user.email))); }

function publicUser(row) {
  return {
    id: row.id,
    email: row.email,
    name: row.display_name,
    displayName: row.display_name,
    accountType: row.account_type,
    role: row.role,
    isDeveloper: isTrue(row.is_developer),
    isGuest: !!guestHandle(row.email),
    isPro: false,
    pro: false
  };
}

function publicBot(row) {
  return {
    id: row.id,
    name: row.name,
    handle: row.handle,
    astrologySystem: row.astrology_system,
    specialty: row.specialty,
    bio: row.bio,
    isAI: isTrue(row.is_ai),
    enabled: isTrue(row.enabled)
  };
}

async function sessionUser(request, sql) {
  const token = readCookie(request, COOKIE_NAME);
  if (!token) return null;
  const tokenHash = await sha256Hex(token);
  const rows = await query(sql, [
    'SELECT u.id, u.email, u.display_name, u.account_type, u.role, u.is_developer ' +
    'FROM app_sessions s JOIN app_users u ON u.id = s.user_id ' +
    'WHERE s.token_hash = ', " AND julianday(s.expires_at) > julianday('now') LIMIT 1"
  ], tokenHash);
  return rows[0] ? publicUser(rows[0]) : null;
}

async function createSession(request, sql, user) {
  const token = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const tokenHash = await sha256Hex(token);
  const sessionUser = publicUser(user);
  const maxAge = sessionUser.isGuest ? GUEST_SESSION_TTL_SECONDS : SESSION_TTL_SECONDS;
  const expiresAt = new Date(Date.now() + maxAge * 1000).toISOString();
  await query(sql, [
    'INSERT INTO app_sessions (token_hash, user_id, expires_at) VALUES (',
    ', ',
    ', ',
    ')'
  ], tokenHash, user.id, expiresAt);
  await query(sql, ['UPDATE app_users SET last_login_at = CURRENT_TIMESTAMP WHERE id = ', ''], user.id);
  return json({ ok: true, user: sessionUser }, 200, { 'Set-Cookie': sessionCookie(token, maxAge) });
}

async function getFirebaseConfig(sql) {
  const rows = await query(sql, [
    'SELECT api_key, auth_domain, project_id, app_id, measurement_id, updated_at ' +
    'FROM firebase_config WHERE id = 1 LIMIT 1'
  ]);
  return rows[0] || null;
}

function publicFirebaseConfig(row) {
  if (!row) return null;
  return {
    apiKey: row.api_key,
    authDomain: row.auth_domain,
    projectId: row.project_id,
    appId: row.app_id,
    measurementId: row.measurement_id || ''
  };
}

function decodeJwtSegment(segment) {
  const normalized = String(segment || '').replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - normalized.length % 4) % 4);
  const binary = atob(padded);
  const bytes = Uint8Array.from(binary, character => character.charCodeAt(0));
  return JSON.parse(new TextDecoder().decode(bytes));
}

async function loadFirebaseSigningKeys(force = false) {
  if (!force && firebaseSigningKeys && Date.now() < firebaseSigningKeysExpiresAt) {
    return firebaseSigningKeys;
  }
  if (!force && firebaseSigningKeysPromise) return firebaseSigningKeysPromise;
  firebaseSigningKeysPromise = (async () => {
    const response = await fetch('https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com', {
      headers: { 'Accept': 'application/json' },
      cf: { cacheTtl: 3600, cacheEverything: true }
    });
    if (!response.ok) throw new Error('Firebase signing keys could not be retrieved.');
    const result = await response.json();
    if (!Array.isArray(result.keys) || !result.keys.length) throw new Error('Firebase signing keys response was invalid.');
    const cacheHeader = response.headers.get('Cache-Control') || '';
    const maxAge = Number((cacheHeader.match(/max-age=(\d+)/i) || [])[1] || 3600);
    firebaseSigningKeys = result.keys;
    firebaseSigningKeysExpiresAt = Date.now() + Math.max(300, Math.min(maxAge, 86400)) * 1000;
    return firebaseSigningKeys;
  })();
  try {
    return await firebaseSigningKeysPromise;
  } finally {
    firebaseSigningKeysPromise = null;
  }
}

async function verifyFirebaseIdToken(idToken, projectId) {
  if (typeof idToken !== 'string' || idToken.length < 100 || idToken.length > 12000) {
    throw new Error('Firebase did not return a valid ID token.');
  }
  const parts = idToken.split('.');
  if (parts.length !== 3) throw new Error('Firebase ID token format is invalid.');
  let header, claims;
  try {
    header = decodeJwtSegment(parts[0]);
    claims = decodeJwtSegment(parts[1]);
  } catch {
    throw new Error('Firebase ID token could not be decoded.');
  }
  if (header.alg !== 'RS256' || typeof header.kid !== 'string') {
    throw new Error('Firebase ID token signing method is not supported.');
  }
  if (claims.aud !== projectId || claims.iss !== 'https://securetoken.google.com/' + projectId) {
    throw new Error('Firebase ID token belongs to a different project.');
  }
  const now = Math.floor(Date.now() / 1000);
  if (typeof claims.sub !== 'string' || !claims.sub || claims.sub.length > 128 ||
      !Number.isFinite(claims.exp) || claims.exp <= now ||
      !Number.isFinite(claims.iat) || claims.iat > now + 60 ||
      !Number.isFinite(claims.auth_time) || claims.auth_time > now + 60) {
    throw new Error('Firebase ID token has expired or contains invalid time claims.');
  }
  if (claims.email_verified !== true) {
    throw new Error('Verify your email address before signing in to Vaani.');
  }
  const provider = claims.firebase?.sign_in_provider;
  if (!['password', 'google.com'].includes(provider)) {
    throw new Error('This Firebase sign-in provider is not enabled for Vaani.');
  }

  let keys = await loadFirebaseSigningKeys();
  let jwk = keys.find(key => key.kid === header.kid && key.kty === 'RSA' && key.use !== 'enc');
  if (!jwk) {
    keys = await loadFirebaseSigningKeys(true);
    jwk = keys.find(key => key.kid === header.kid && key.kty === 'RSA' && key.use !== 'enc');
  }
  if (!jwk) throw new Error('Firebase signing key was not recognized.');

  const publicKey = await crypto.subtle.importKey(
    'jwk',
    jwk,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['verify']
  );
  const signatureText = parts[2].replace(/-/g, '+').replace(/_/g, '/');
  const signaturePadded = signatureText + '='.repeat((4 - signatureText.length % 4) % 4);
  const signatureBinary = atob(signaturePadded);
  const signature = Uint8Array.from(signatureBinary, character => character.charCodeAt(0));
  const signedBytes = encoder.encode(parts[0] + '.' + parts[1]);
  const valid = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', publicKey, signature, signedBytes);
  if (!valid) throw new Error('Firebase ID token signature is invalid.');

  const email = String(claims.email || '').trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
    throw new Error('The verified Firebase account does not contain a valid email address.');
  }
  return { ...claims, email, provider };
}

async function createFirebaseSession(request, sql) {
  if (!isSameOrigin(request)) return json({ error: 'Request origin could not be verified.' }, 403);
  const body = await readJson(request, 16000);
  const config = await getFirebaseConfig(sql);
  if (!config) return json({ error: 'Firebase is not configured yet. Add the Web App settings in Developer → Firebase Authentication.' }, 503);

  const claims = await verifyFirebaseIdToken(String(body.idToken || ''), config.project_id);
  const accountType = body.accountType === 'astrologer' ? 'astrologer' : 'seeker';
  const requestedName = String(body.displayName || claims.name || claims.email.split('@')[0]).trim().replace(/\s+/g, ' ').slice(0, 48);
  if (requestedName.length < 2) return json({ error: 'Your display name must contain at least 2 characters.' }, 400);

  let rows = await query(sql, [
    'SELECT id, email, display_name, account_type, role, is_developer, firebase_uid ' +
    'FROM app_users WHERE firebase_uid = ', ' LIMIT 1'
  ], claims.sub);
  let user = rows[0] || null;

  if (!user) {
    rows = await query(sql, [
      'SELECT id, email, display_name, account_type, role, is_developer, firebase_uid ' +
      'FROM app_users WHERE lower(email) = ', ' LIMIT 1'
    ], claims.email);
    user = rows[0] || null;
  }

  if (user) {
    if (user.role === 'developer') return json({ error: 'Developer accounts must use the separate Developer sign-in.' }, 403);
    if (user.firebase_uid && user.firebase_uid !== claims.sub) {
      return json({ error: 'This email is already linked to a different Firebase identity. Contact support.' }, 409);
    }
    if (!user.firebase_uid) {
      await query(sql, [
        'UPDATE app_users SET firebase_uid = ', ', auth_provider = ', ', email_verified = 1 ' +
        'WHERE id = ', ' AND firebase_uid IS NULL'
      ], claims.sub, claims.provider, user.id);
    }
  } else {
    const id = crypto.randomUUID();
    try {
      await query(sql, [
        'INSERT INTO app_users (id, email, display_name, account_type, role, is_developer, password_hash, email_verified, firebase_uid, auth_provider) ' +
        'VALUES (',
        ', ',
        ', ',
        ', ',
        ', ',
        ', ',
        ', ',
        ', 1, ',
        ', ',
        ')'
      ], id, claims.email, requestedName, accountType, 'user', 0, 'firebase-managed', claims.sub, claims.provider);
      const result = await statement.bind(
        id, user.id, cleanParts[index], JSON.stringify(tags), index === 0 && body.forecast === true ? 1 : 0,
        threadId, threadId ? index + 1 : null, threadId ? cleanParts.length : null,
        index === 0 ? quotePostId : null, JSON.stringify(postImages)
      ).all();
      const row = result.results?.[0];
      saved.push({
        id: row.id, text: row.body, tags: JSON.parse(row.tags_json || '[]'),
        forecast: isTrue(row.forecast), threadId: row.thread_id || null,
        threadPart: row.thread_part || null, threadTotal: row.thread_total || null,
        quotePostId: row.quote_post_id || null, images: JSON.parse(row.images_json || '[]'),
        authorId: user.id, authorName: user.name, likeCount: 0, repostCount: 0,
        liked: false, reposted: false, createdAt: row.created_at
      });
    }
    return json({ posts: saved }, 201);
  }

  const postEngagementMatch = path.match(/^\/api\/posts\/([^/]+)\/(like|repost)$/);
  if (postEngagementMatch && request.method === 'POST') {
    if (!isSameOrigin(request)) return json({ error: 'Request origin could not be verified.' }, 403);
    const user = await signedInUser(request, sql);
    if (!user) return json({ error: 'Please sign in to interact with posts.' }, 401);
    const postId = decodeURIComponent(postEngagementMatch[1]);
    const kind = postEngagementMatch[2];
    if (isGuestUser(user) && kind !== 'like') return json({ error: 'Guest accounts can only like posts. Create a full account to repost.' }, 403);
    const exists = await query(sql, [
      kind === 'like'
        ? 'SELECT post_id FROM graha_post_likes WHERE post_id = '
        : 'SELECT post_id FROM graha_post_reposts WHERE post_id = ',
      ' AND user_id = ', ' LIMIT 1'
    ], postId, user.id);
    const wasActive = exists.length > 0;
    if (kind === 'like') {
      if (wasActive) await query(sql, ['DELETE FROM graha_post_likes WHERE post_id = ', ' AND user_id = ', ''], postId, user.id);
      else await query(sql, ['INSERT INTO graha_post_likes (post_id, user_id) VALUES (', ', ', ')'], postId, user.id);
    } else {
      if (wasActive) await query(sql, ['DELETE FROM graha_post_reposts WHERE post_id = ', ' AND user_id = ', ''], postId, user.id);
      else await query(sql, ['INSERT INTO graha_post_reposts (post_id, user_id) VALUES (', ', ', ')'], postId, user.id);
    }
    const countRows = await query(sql, [
      kind === 'like'
        ? 'SELECT COUNT(*) AS total FROM graha_post_likes WHERE post_id = '
        : 'SELECT COUNT(*) AS total FROM graha_post_reposts WHERE post_id = ', ''
    ], postId);
    return json({
      active: !wasActive,
      count: Number(countRows[0]?.total || 0),
      kind
    });
  }

  const astrologyProfileMatch = path.match(/^\/api\/profile\/astrology\/([^/]+)$/);
  if (astrologyProfileMatch && request.method === 'GET') {
    await ensureSocialSchema(sql);
    const viewer = await sessionUser(request, sql);
    if (!viewer) return json({ error: 'Sign in as a guest or with a full account to view profiles.' }, 401);
    const targetId = decodeURIComponent(astrologyProfileMatch[1]);
    const rows = await query(sql, [
      'SELECT sun_sign, moon_sign, ascendant, chart_system, show_astrology ' +
      'FROM graha_profiles WHERE user_id = ', ' LIMIT 1'
    ], targetId);
    const row = rows[0];
    if (!row || (!isTrue(row.show_astrology) && viewer?.id !== targetId)) return json({ profile: null });
    return json({ profile: {
      sunSign: row.sun_sign || '',
      moonSign: row.moon_sign || '',
      ascendant: row.ascendant || '',
      chartSystem: row.chart_system || 'Vedic',
      showAstrology: isTrue(row.show_astrology)
    } });
  }

  if (request.method === 'PUT' && path === '/api/profile/astrology') {
    if (!isSameOrigin(request)) return json({ error: 'Request origin could not be verified.' }, 403);
    const user = await signedInUser(request, sql);
    if (!user) return json({ error: 'Please sign in to save your chart profile.' }, 401);
    if (isGuestUser(user)) return json({ error: 'Guest accounts cannot save chart profiles. Create a full account to continue.' }, 403);
    await ensureSocialSchema(sql);
    const body = await readJson(request);
    const signs = new Set(['Aries','Taurus','Gemini','Cancer','Leo','Virgo','Libra','Scorpio','Sagittarius','Capricorn','Aquarius','Pisces']);
    const sunSign = String(body.sunSign || '');
    const moonSign = String(body.moonSign || '');
    const ascendant = String(body.ascendant || '');
    const chartSystem = ['Vedic','Western','KP'].includes(body.chartSystem) ? body.chartSystem : 'Vedic';
    if (![sunSign, moonSign, ascendant].every(value => !value || signs.has(value))) {
      return json({ error: 'Choose valid zodiac signs.' }, 400);
    }
    if (typeof body.showAstrology !== 'boolean') return json({ error: 'Chart visibility must be selected.' }, 400);
    await query(sql, [
      'INSERT INTO graha_profiles (user_id, sun_sign, moon_sign, ascendant, chart_system, show_astrology, updated_at) VALUES (',
      ', ', ', ', ', ', ', ', ', ', ') ON CONFLICT (user_id) DO UPDATE SET sun_sign = EXCLUDED.sun_sign, ' +
      'moon_sign = EXCLUDED.moon_sign, ascendant = EXCLUDED.ascendant, ' +
      'chart_system = EXCLUDED.chart_system, show_astrology = EXCLUDED.show_astrology, updated_at = CURRENT_TIMESTAMP'
    ], user.id, sunSign, moonSign, ascendant, chartSystem, body.showAstrology ? 1 : 0);
    return json({ ok: true });
  }


  if (request.method === 'GET' && path === '/api/community/questions') {
    await ensureSocialSchema(sql);
    const rows = await query(sql, [`
      SELECT q.id, q.body, q.category, q.author_id AS author_id,
             u.display_name AS author_name, u.email AS author_email
      FROM graha_questions q JOIN app_users u ON u.id = q.author_id
      ORDER BY q.created_at DESC LIMIT 100
    `]);
    return json({ questions: rows.map(row => ({
      id: row.id, text: row.body, category: row.category,
      authorId: row.author_id, authorName: row.author_name, authorHandle: guestHandle(row.author_email)
    })) });
  }

  if (request.method === 'POST' && path === '/api/community/questions') {
    if (!isSameOrigin(request)) return json({ error: 'Request origin could not be verified.' }, 403);
    const user = await signedInUser(request, sql);
    if (!user) return json({ error: 'Please sign in to ask a question.' }, 401);
    if (isGuestUser(user)) return json({ error: 'Guest accounts cannot ask questions. Create a full account to write.' }, 403);
    await ensureSocialSchema(sql);
    const body = await readJson(request);
    const questionText = String(body.text || '').trim();
    const category = String(body.category || 'General Astrology').trim().slice(0, 60) || 'General Astrology';
    if (!questionText || questionText.length > 1200) return json({ error: 'Question must be 1–1200 characters.' }, 400);
    const questionId = crypto.randomUUID();
    await query(sql, [
      'INSERT INTO graha_questions (id, body, category, author_id, created_at) VALUES (',
      ', ', ', ', ', ', ', CURRENT_TIMESTAMP)'
    ], questionId, questionText, category, user.id);
    return json({ question: {
      id: questionId, text: questionText, category,
      authorId: user.id, authorName: user.name
    } }, 201);
  }

  if (request.method === 'GET' && path === '/api/community/answers') {
    await ensureSocialSchema(sql);
    const rows = await query(sql, [
      'SELECT a.id AS id, a.question_id, a.body, a.author_id AS author_id, ' +
      'u.display_name AS author_name, u.email AS author_email ' +
      'FROM graha_answers a JOIN app_users u ON u.id = a.author_id ORDER BY a.created_at'
    ]);
    return json({ answers: rows.map(row => ({
      id: row.id, questionId: row.question_id, text: row.body,
      authorId: row.author_id, authorName: row.author_name, authorHandle: guestHandle(row.author_email)
    })) });
  }

  if (request.method === 'POST' && path === '/api/community/answers') {
    if (!isSameOrigin(request)) return json({ error: 'Request origin could not be verified.' }, 403);
    const user = await signedInUser(request, sql);
    if (!user) return json({ error: 'Please sign in to answer.' }, 401);
    if (isGuestUser(user)) return json({ error: 'Guest accounts cannot answer questions. Create a full account to write.' }, 403);
    if (user.accountType !== 'astrologer' && user.role !== 'astrologer') {
      return json({ error: 'Only astrologer accounts can answer questions.' }, 403);
    }
    await ensureSocialSchema(sql);
    const body = await readJson(request);
    const questionId = String(body.questionId || '').trim();
    const answerText = String(body.text || '').trim();
    if (!questionId || questionId.length > 80) return json({ error: 'Question reference is invalid.' }, 400);
    if (!answerText || answerText.length > 2000) return json({ error: 'Answer must be 1–2000 characters.' }, 400);
    const answerId = crypto.randomUUID();
    await query(sql, [
      'INSERT INTO graha_answers (id, question_id, body, author_id, created_at) VALUES (',
      ', ', ', ', ', ', ', CURRENT_TIMESTAMP)'
    ], answerId, questionId, answerText, user.id);
    return json({ answer: {
      id: answerId, questionId, text: answerText, authorId: user.id,
      authorName: user.name
    } }, 201);
  }


  if (request.method === 'GET' && path === '/api/trends') {
    await ensureSocialSchema(sql);
    const rows = await query(sql, [`
      SELECT topic,
             COUNT(*) AS activity_count,
             COUNT(*) FILTER (WHERE event_type IN ('post','question')) AS discussion_count,
             COUNT(*) FILTER (WHERE event_type = 'post') AS post_count,
             COUNT(*) FILTER (WHERE event_type = 'question') AS question_count,
             COUNT(*) FILTER (WHERE event_type IN ('like','repost')) AS engagement_count,
             SUM(CASE event_type WHEN 'post' THEN 3 WHEN 'question' THEN 2 WHEN 'repost' THEN 2 ELSE 1 END) AS trend_score,
             MAX(created_at) AS last_activity
      FROM graha_trend_events
      WHERE created_at >= datetime('now', '-7 days')
      GROUP BY topic
      ORDER BY trend_score DESC, last_activity DESC
      LIMIT 12
    `]);
    return json({ trends: rows.map(row => ({
      topic: row.topic,
      activityCount: Number(row.activity_count || 0),
      discussionCount: Number(row.discussion_count || 0),
      postCount: Number(row.post_count || 0),
      questionCount: Number(row.question_count || 0),
      engagementCount: Number(row.engagement_count || 0),
      trendScore: Number(row.trend_score || 0)
    })), window: '7d' });
  }

  if (request.method === 'POST' && path === '/api/trends/activity') {
    if (!isSameOrigin(request)) return json({ error: 'Request origin could not be verified.' }, 403);
    const user = await signedInUser(request, sql);
    if (!user) return json({ error: 'Please sign in to update community trends.' }, 401);
    if (isGuestUser(user)) return json({ error: 'Guest accounts cannot create discussion activity.' }, 403);
    await ensureSocialSchema(sql);
    const body = await readJson(request);
    const topics = Array.isArray(body.topics) ? body.topics.slice(0, 8) : [];
    const eventType = String(body.eventType || '');
    const subjectId = String(body.subjectId || '').trim();
    if (!['post','question','like','repost'].includes(eventType)) return json({ error: 'Invalid trend activity type.' }, 400);
    if (!subjectId || subjectId.length > 80) return json({ error: 'Invalid activity reference.' }, 400);
    const normalized = [...new Set(topics.map(value => String(value || '').trim().replace(/^#/, '').slice(0, 40)).filter(value => /^[A-Za-z0-9 &.'-]{1,40}$/.test(value)))];
    if (!normalized.length) return json({ ok: true, recorded: 0 });
    for (const topic of normalized) {
      await query(sql, [
        'INSERT INTO graha_trend_events (id, topic, event_type, subject_id, actor_id, created_at) VALUES (',
        ', ', ', ', ', ', ', ', ', CURRENT_TIMESTAMP) ON CONFLICT (actor_id, subject_id, topic, event_type) DO NOTHING'
      ], crypto.randomUUID(), topic, eventType, subjectId, user.id);
    }
    return json({ ok: true, recorded: normalized.length });
  }

  if (request.method === 'GET' && path === '/api/developer/bots/status') {
    const access = await requireDeveloper(request, sql);
    if (access.response) return access.response;
    return json(await botAutomationStatus(sql));
  }
  if (request.method === 'POST' && path === '/api/developer/bots/run') {
    if (!isSameOrigin(request)) return json({ error: 'Request origin could not be verified.' }, 403);
    const access = await requireDeveloper(request, sql);
    if (access.response) return access.response;
    const result = await runBotCycle(env, 'manual-' + crypto.randomUUID(), Date.now());
    return json({ result, status: await botAutomationStatus(sql) });
  }

  if (request.method === 'GET' && path === '/api/bots') {
    const rows = await query(sql, [
      'SELECT id, name, handle, astrology_system, specialty, bio, is_ai, enabled ' +
      'FROM ai_bots WHERE enabled = true ORDER BY name'
    ]);
    return json({ bots: rows.map(publicBot) });
  }

  if (path === '/api/developer/bots' && request.method === 'GET') {
    const access = await requireDeveloper(request, sql);
    if (access.response) return access.response;
    const rows = await query(sql, [
      'SELECT id, name, handle, astrology_system, specialty, bio, is_ai, enabled ' +
      'FROM ai_bots ORDER BY name'
    ]);
    return json({ bots: rows.map(publicBot) });
  }

  const botMatch = path.match(/^\/api\/developer\/bots\/([a-z0-9_-]+)$/i);
  if (botMatch && request.method === 'PATCH') {
    if (!isSameOrigin(request)) return json({ error: 'Request origin could not be verified.' }, 403);
    const access = await requireDeveloper(request, sql);
    if (access.response) return access.response;
    const body = await readJson(request);
    if (typeof body.enabled !== 'boolean') return json({ error: 'enabled must be true or false.' }, 400);
    const rows = await query(sql, [
      'UPDATE ai_bots SET enabled = ', ', updated_at = CURRENT_TIMESTAMP WHERE id = ', ' ' +
      'RETURNING id, name, handle, astrology_system, specialty, bio, is_ai, enabled'
    ], body.enabled ? 1 : 0, botMatch[1]);
    if (!rows[0]) return json({ error: 'Bot not found.' }, 404);
    return json({ bot: publicBot(rows[0]) });
  }

  return json({ error: 'API route not found.' }, 404);
}

export default {
  async fetch(request, env) {
    try {
      return await handleApi(request, env);
    } catch (error) {
      console.error('Vaani Worker error:', error?.message || error);
      return json({ error: 'The server could not complete this request.' }, 500);
    }
  },
  async scheduled(controller, env, ctx) {
    const scheduledAt = Number(controller.scheduledTime || Date.now());
    const runKey = 'hour-' + Math.floor(scheduledAt / 3600000);
    ctx.waitUntil(runBotCycle(env, runKey, scheduledAt).then(
      result => console.log('Graha AI bot cycle:', JSON.stringify(result)),
      error => console.error('Graha AI bot cycle failed:', error?.message || error)
    ));
  }
};
