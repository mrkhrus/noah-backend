// NOAH backend (SRS FR-02 / FR-08).
// Responsibilities: verify the user's Firebase ID token, attach saved
// personal memory + upcoming reminders as context, call the Gemini API with
// the server-side key, return the reply. The Gemini key exists ONLY here.
//
// No Firebase service account is used. The ID token is verified against
// Google's published public certificates, and the user's records are read
// through the Firestore REST API using the user's OWN ID token — so the
// published Firestore security rules (users/{uid} only for matching
// auth.uid) enforce isolation, and this backend can never read another
// user's data. The only secret it holds is the Gemini API key.
const express = require('express');
const cors = require('cors');

const GEMINI_MODEL = process.env.GEMINI_MODEL || 'gemini-2.5-flash';
const FIREBASE_PROJECT_ID = 'noah-43f8b';
const TOKEN_ISSUER = `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`;
const GOOGLE_CERTS_URL =
  'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com';

// --- Firebase ID token verification (no Admin SDK) -------------------------
// Google publishes the x509 certificates that sign Firebase ID tokens at
// GOOGLE_CERTS_URL, keyed by kid. Cache them until the Cache-Control
// max-age expires, then refetch.
let certCache = { keys: null, expiresAt: 0 };
let josePromise = null;
function loadJose() {
  if (!josePromise) josePromise = import('jose');
  return josePromise;
}

async function getSigningKeys() {
  if (certCache.keys && Date.now() < certCache.expiresAt) return certCache.keys;
  const res = await fetch(GOOGLE_CERTS_URL);
  if (!res.ok) throw new Error(`Could not fetch Google signing certificates (${res.status}).`);
  const certs = await res.json();
  const { importX509 } = await loadJose();
  const keys = {};
  for (const [kid, pem] of Object.entries(certs)) {
    keys[kid] = await importX509(pem, 'RS256');
  }
  const maxAge = /max-age=(\d+)/.exec(res.headers.get('cache-control') || '');
  certCache = { keys, expiresAt: Date.now() + (maxAge ? Number(maxAge[1]) * 1000 : 3600_000) };
  return keys;
}

async function verifyIdToken(token) {
  const { jwtVerify, decodeProtectedHeader } = await loadJose();
  const { kid, alg } = decodeProtectedHeader(token);
  if (alg !== 'RS256' || !kid) throw new Error('Unexpected token header.');
  let keys = await getSigningKeys();
  if (!keys[kid]) {
    // Key rotation: force one refetch before giving up.
    certCache = { keys: null, expiresAt: 0 };
    keys = await getSigningKeys();
  }
  if (!keys[kid]) throw new Error('Unknown signing key.');
  const { payload } = await jwtVerify(token, keys[kid], {
    algorithms: ['RS256'],
    audience: FIREBASE_PROJECT_ID,
    issuer: TOKEN_ISSUER,
  });
  // jwtVerify already checked signature, aud, iss and exp. Firebase also
  // requires a non-empty sub (the uid) and iat/auth_time in the past.
  const now = Math.floor(Date.now() / 1000);
  if (!payload.sub || typeof payload.sub !== 'string') throw new Error('Token has no subject.');
  if (typeof payload.iat !== 'number' || payload.iat > now + 60) throw new Error('Token issued in the future.');
  if (typeof payload.auth_time === 'number' && payload.auth_time > now + 60) {
    throw new Error('Token auth_time in the future.');
  }
  return { uid: payload.sub, email: payload.email || null };
}

// --- Firestore REST reads with the user's own token ------------------------
// Firestore REST returns typed values ({ stringValue }, { booleanValue },
// { integerValue: "123" }, { timestampValue }, { nullValue }, ...).
function decodeValue(value) {
  if (!value || typeof value !== 'object') return null;
  if ('stringValue' in value) return value.stringValue;
  if ('booleanValue' in value) return value.booleanValue;
  if ('integerValue' in value) return Number(value.integerValue);
  if ('doubleValue' in value) return value.doubleValue;
  if ('timestampValue' in value) return Date.parse(value.timestampValue);
  if ('nullValue' in value) return null;
  if ('arrayValue' in value) return (value.arrayValue.values || []).map(decodeValue);
  if ('mapValue' in value) return decodeFields(value.mapValue.fields || {});
  return null;
}
function decodeFields(fields) {
  const out = {};
  for (const [name, value] of Object.entries(fields || {})) out[name] = decodeValue(value);
  return out;
}

async function listUserCollection(uid, collection, idToken) {
  const url =
    `https://firestore.googleapis.com/v1/projects/${FIREBASE_PROJECT_ID}` +
    `/databases/(default)/documents/users/${encodeURIComponent(uid)}/${collection}?pageSize=50`;
  const res = await fetch(url, { headers: { Authorization: `Bearer ${idToken}` } });
  if (!res.ok) throw new Error(`Firestore read failed (${res.status}).`);
  const body = await res.json();
  return (body.documents || []).map((doc) => decodeFields(doc.fields));
}

const app = express();
const origins = (process.env.ALLOWED_ORIGINS || '*')
  .split(',').map((s) => s.trim().replace(/\/$/, '')).filter(Boolean);
app.use(cors({
  origin: origins.includes('*') ? true : origins,
  methods: ['GET', 'POST', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization'],
}));
app.use(express.json({ limit: '64kb' }));

app.get('/health', (req, res) => {
  res.json({ ok: true, service: 'noah-backend', model: GEMINI_MODEL, geminiKeyConfigured: !!process.env.GEMINI_API_KEY });
});

// FR-08: reject protected requests without a valid Firebase identity token.
async function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Authentication required. Please sign in again.', type: 'auth' });
  try {
    req.user = await verifyIdToken(token);
    req.idToken = token;
    next();
  } catch {
    return res.status(401).json({ error: 'Your session is invalid or expired. Please sign in again.', type: 'auth' });
  }
}

app.post('/api/chat', requireAuth, async (req, res) => {
  const message = typeof req.body?.message === 'string' ? req.body.message.trim() : '';
  const history = Array.isArray(req.body?.history) ? req.body.history.slice(-10) : [];
  if (!message) return res.status(400).json({ error: 'Message must not be empty.', type: 'invalid_input' });
  if (message.length > 4000) return res.status(400).json({ error: 'Message is too long (max 4000 characters).', type: 'invalid_input' });
  if (!process.env.GEMINI_API_KEY) {
    return res.status(503).json({ error: 'AI service is not configured on the server yet (missing GEMINI_API_KEY).', type: 'upstream' });
  }

  // FR-04 / FR-05: context from the user's own saved records only, read
  // with the user's own token so Firestore rules enforce the isolation.
  let memoryLines = [], reminderLines = [];
  try {
    const [memory, reminders] = await Promise.all([
      listUserCollection(req.user.uid, 'memory', req.idToken),
      listUserCollection(req.user.uid, 'reminders', req.idToken),
    ]);
    memoryLines = memory.map((d) => d.fact).filter(Boolean);
    reminderLines = reminders
      .filter((r) => !r.completed && r.title)
      .map((r) => r.title + (r.dueAt ? ` (due ${new Date(r.dueAt).toISOString()})` : ''));
  } catch { /* context is best-effort; chat still works without it */ }

  const system = [
    'You are NOAH, the Natural Online Assistant Hub, a helpful personal assistant.',
    'Reply in English only. Be clear, warm and concise.',
    'Never invent personal facts, reminders or prayer times. If you do not know, say so.',
    memoryLines.length ? 'Saved personal memory about this user:\n- ' + memoryLines.join('\n- ') : '',
    reminderLines.length ? 'User\'s open reminders/tasks:\n- ' + reminderLines.join('\n- ') : '',
  ].filter(Boolean).join('\n\n');

  // Gemini requires contents to start with a user turn and alternate roles.
  // History can contain consecutive same-role turns (e.g. offline replies),
  // so drop leading model turns and merge consecutive same-role turns.
  const contents = [];
  for (const h of [...history.filter((x) => x && x.text), { role: 'user', text: message }]) {
    const role = h.role === 'assistant' ? 'model' : 'user';
    const text = String(h.text).slice(0, 4000);
    if (contents.length === 0 && role === 'model') continue;
    const last = contents[contents.length - 1];
    if (last && last.role === role) last.parts[0].text += '\n' + text;
    else contents.push({ role, parts: [{ text }] });
  }

  try {
    const url = `https://generativelanguage.googleapis.com/v1beta/models/${GEMINI_MODEL}:generateContent`;
    const geminiRes = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-goog-api-key': process.env.GEMINI_API_KEY },
      body: JSON.stringify({ systemInstruction: { parts: [{ text: system }] }, contents }),
      signal: AbortSignal.timeout(45000),
    });
    const payload = await geminiRes.json().catch(() => ({}));
    if (!geminiRes.ok) {
      return res.status(502).json({
        error: 'The AI service could not answer right now. Please try again in a moment.',
        type: 'upstream',
      });
    }
    const reply = payload?.candidates?.[0]?.content?.parts?.map((p) => p.text || '').join('').trim();
    if (!reply) {
      const blocked = payload?.promptFeedback?.blockReason || payload?.candidates?.[0]?.finishReason === 'SAFETY';
      return res.status(502).json({
        error: blocked
          ? 'NOAH cannot answer that request. Please rephrase and try again.'
          : 'The AI service returned an empty reply. Please try again.',
        type: 'upstream',
      });
    }
    return res.json({ reply, model: GEMINI_MODEL });
  } catch {
    return res.status(502).json({ error: 'Could not reach the AI service. Check the server connection and try again.', type: 'upstream' });
  }
});

app.use((req, res) => res.status(404).json({ error: 'Not found.', type: 'invalid_input' }));
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  if (err?.type === 'entity.too.large') return res.status(413).json({ error: 'Message is too long.', type: 'invalid_input' });
  if (err instanceof SyntaxError) return res.status(400).json({ error: 'Invalid request format.', type: 'invalid_input' });
  return res.status(500).json({ error: 'Server error. Please try again.', type: 'upstream' });
});
module.exports = app;
