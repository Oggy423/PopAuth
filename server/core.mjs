// PopAuth server: accounts, emailed sign-in codes, sessions and an encrypted vault copy.
// The server never sees a password or a decryption key: the vault it stores is already encrypted on the phone.
// All outside things (storage, email, clock, Google check) are passed in, so everything here is unit-tested.

const CODE_TTL_MS = 10 * 60 * 1000;
const RESEND_COOLDOWN_MS = 30 * 1000;
const MAX_REQUESTS_PER_HOUR = 5;
const MAX_TRIES = 5;
const SESSION_TTL_MS = 90 * 24 * 3600 * 1000;
const MAX_SESSIONS = 20;
const MAX_VAULT_BYTES = 1_000_000;
const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,255}\.[^\s@]{2,}$/;

const enc = new TextEncoder();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const sha256 = async (text) => hex(await crypto.subtle.digest('SHA-256', enc.encode(text)));
const randomHex = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));

function sameText(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

function randomCode() {
  const n = crypto.getRandomValues(new Uint32Array(1))[0] % 1_000_000;
  return String(n).padStart(6, '0');
}

export function normalizeEmail(value) {
  const e = String(value || '').trim().toLowerCase();
  return e.length <= 254 && EMAIL_RE.test(e) ? e : null;
}

class HttpError extends Error {
  constructor(status, message, extra) {
    super(message);
    this.status = status;
    this.extra = extra;
  }
}

export function createApi({ store, mailer, googleVerifier = null, now = () => Date.now(), allowedOrigins = ['https://localhost', 'http://localhost'] }) {
  const acctKey = async (email) => 'acct:' + (await sha256(email));
  const codeKey = async (email) => 'code:' + (await sha256(email));
  const sessKey = async (token) => 'sess:' + (await sha256(token));

  async function startSession(email) {
    const key = await acctKey(email);
    let acct = await store.get(key);
    const isNew = !acct;
    if (!acct) acct = { email, created: now(), rev: 0, vault: null, sessions: [] };
    const token = randomHex(32);
    const hash = await sha256(token);
    await store.set('sess:' + hash, { email, expires: now() + SESSION_TTL_MS });
    acct.sessions = [...(acct.sessions || []), hash];
    while (acct.sessions.length > MAX_SESSIONS) await store.delete('sess:' + acct.sessions.shift());
    await store.set(key, acct);
    return { token, email, isNew, hasVault: !!acct.vault };
  }

  async function auth(request) {
    const header = request.headers.get('authorization') || '';
    const token = header.startsWith('Bearer ') ? header.slice(7).trim() : '';
    if (!/^[0-9a-f]{64}$/.test(token)) throw new HttpError(401, 'Please sign in again');
    const sess = await store.get(await sessKey(token));
    if (!sess || sess.expires < now()) throw new HttpError(401, 'Please sign in again');
    const key = await acctKey(sess.email);
    const acct = await store.get(key);
    if (!acct) throw new HttpError(401, 'Please sign in again');
    return { token, acct, key };
  }

  const routes = {
    // ---- sign in with an emailed code
    'POST /api/auth/request': async (request, body) => {
      const email = normalizeEmail(body.email);
      if (!email) throw new HttpError(400, 'Enter a valid email address');
      const key = await codeKey(email);
      const prev = (await store.get(key)) || {};
      const hourAgo = now() - 3600 * 1000;
      const recent = (prev.sends || []).filter((t) => t > hourAgo);
      if (recent.length && now() - recent[recent.length - 1] < RESEND_COOLDOWN_MS) throw new HttpError(429, 'Please wait a few seconds before asking for another code');
      if (recent.length >= MAX_REQUESTS_PER_HOUR) throw new HttpError(429, 'Too many codes requested. Try again in an hour');
      const code = randomCode();
      const salt = randomHex(8);
      await store.set(key, { salt, hash: await sha256(salt + ':' + code), exp: now() + CODE_TTL_MS, tries: 0, sends: [...recent, now()] });
      try {
        await mailer.sendCode(email, code);
      } catch {
        throw new HttpError(502, 'Could not send the email. Try again in a moment');
      }
      return { ok: true }; // same answer whether or not the account exists
    },

    'POST /api/auth/verify': async (request, body) => {
      const email = normalizeEmail(body.email);
      const code = String(body.code || '').replace(/\s/g, '');
      if (!email || !/^\d{6}$/.test(code)) throw new HttpError(400, 'Enter the 6-digit code from the email');
      const key = await codeKey(email);
      const rec = await store.get(key);
      if (!rec || rec.exp < now() || rec.tries >= MAX_TRIES) throw new HttpError(400, 'That code has expired. Ask for a new one');
      if (!sameText(rec.hash, await sha256(rec.salt + ':' + code))) {
        rec.tries += 1;
        await store.set(key, rec);
        throw new HttpError(400, rec.tries >= MAX_TRIES ? 'Too many wrong codes. Ask for a new one' : 'That code is not right');
      }
      await store.delete(key);
      return startSession(email);
    },

    // ---- sign in with Google (the phone sends an ID token; we check it with Google)
    'POST /api/auth/google': async (request, body) => {
      if (!googleVerifier) throw new HttpError(501, 'Google sign-in is not set up yet');
      let info;
      try {
        info = await googleVerifier(String(body.idToken || ''));
      } catch {
        throw new HttpError(401, 'Google sign-in failed');
      }
      const email = normalizeEmail(info?.email);
      if (!email || !info.emailVerified) throw new HttpError(401, 'Google sign-in failed');
      return startSession(email);
    },

    'POST /api/auth/logout': async (request) => {
      const { token, acct, key } = await auth(request);
      const hash = await sha256(token);
      await store.delete('sess:' + hash);
      acct.sessions = (acct.sessions || []).filter((h) => h !== hash);
      await store.set(key, acct);
      return { ok: true };
    },

    'GET /api/me': async (request) => {
      const { acct } = await auth(request);
      return { email: acct.email, hasVault: !!acct.vault, rev: acct.rev };
    },

    // ---- encrypted vault copy (opaque to the server)
    'GET /api/vault': async (request) => {
      const { acct } = await auth(request);
      if (!acct.vault) throw new HttpError(404, 'No vault yet');
      return { record: acct.vault, rev: acct.rev };
    },

    'PUT /api/vault': async (request, body) => {
      const { acct, key } = await auth(request);
      const r = body.record;
      if (!r || typeof r !== 'object' || typeof r.data !== 'string' || typeof r.iv !== 'string' || ![1, 2].includes(r.v)) throw new HttpError(400, 'That is not a vault');
      if (JSON.stringify(r).length > MAX_VAULT_BYTES) throw new HttpError(413, 'The vault is too large');
      if (Number(body.baseRev) !== acct.rev) throw new HttpError(409, 'The vault changed on another device', { record: acct.vault, rev: acct.rev });
      acct.vault = r;
      acct.rev += 1;
      await store.set(key, acct);
      return { rev: acct.rev };
    },

    // ---- delete the account and everything stored for it
    'DELETE /api/account': async (request) => {
      const { acct, key } = await auth(request);
      for (const h of acct.sessions || []) await store.delete('sess:' + h);
      await store.delete(await codeKey(acct.email));
      await store.delete(key);
      return { ok: true };
    },

    'GET /api/time': async () => ({ now: now() }),
  };

  function cors(request) {
    const origin = request.headers.get('origin');
    const h = { 'cache-control': 'no-store', vary: 'Origin' };
    if (origin && allowedOrigins.includes(origin)) {
      h['access-control-allow-origin'] = origin;
      h['access-control-allow-headers'] = 'authorization, content-type';
      h['access-control-allow-methods'] = 'GET, POST, PUT, DELETE, OPTIONS';
      h['access-control-max-age'] = '600';
    }
    return h;
  }

  const json = (status, data, headers) => new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json', ...headers } });

  return async function handle(request) {
    const headers = cors(request);
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers });
    try {
      const url = new URL(request.url);
      const route = routes[`${request.method} ${url.pathname.replace(/\/+$/, '')}`];
      if (!route) throw new HttpError(404, 'Not found');
      let body = {};
      if (request.method === 'POST' || request.method === 'PUT') {
        const text = await request.text();
        if (text.length > MAX_VAULT_BYTES + 1000) throw new HttpError(413, 'Request too large');
        try {
          body = text ? JSON.parse(text) : {};
        } catch {
          throw new HttpError(400, 'Bad request');
        }
        if (!body || typeof body !== 'object') throw new HttpError(400, 'Bad request');
      }
      return json(200, await route(request, body), headers);
    } catch (e) {
      if (e instanceof HttpError) return json(e.status, { error: e.message, ...(e.extra || {}) }, headers);
      return json(500, { error: 'Something went wrong on our side' }, headers);
    }
  };
}
