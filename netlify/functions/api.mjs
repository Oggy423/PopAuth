// PopAuth Netlify Function: login-by-code, sessions, encrypted vault sync.
// Endpoints (all JSON):
//   POST /api/auth/request   { email }            -> { ok } (or { code } in dev)
//   POST /api/auth/verify    { email, code }      -> { token, email }
//   POST /api/auth/session   { token }            -> { email, expires }
//   POST /api/auth/signout   { token }            -> { ok }
//   POST /api/vault/sync     { token, ciphertext, revision } -> { revision, ciphertext, conflict }
//   GET  /api/vault          ?token=...           -> { revision, ciphertext }
//   POST /api/auth/delete    { token }            -> { ok }
import { requestCode, verifyCode, getSession, syncVault, getVault, deleteAccount, signOut } from '../../server/core.mjs';
import { sendCode } from '../../server/mailer.mjs';

const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '').split(',').map((o) => o.trim()).filter(Boolean);
const DEV = process.env.NETLIFY_DEV === '1' || process.env.NODE_ENV === 'development';

function cors(origin) {
  if (!ALLOWED_ORIGINS.length || ALLOWED_ORIGINS.includes(origin || '*')) return origin || '*';
  return ALLOWED_ORIGINS[0] || '*';
}

export default async (req, context) => {
  const origin = req.headers.get('origin') || '';
  const aco = cors(origin);

  if (req.method === 'OPTIONS') {
    return new Response(null, {
      status: 204,
      headers: {
        'Access-Control-Allow-Origin': aco,
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
        'Access-Control-Allow-Headers': 'content-type',
        'Access-Control-Max-Age': '86400',
      },
    });
  }

  const url = new URL(req.url);
  const path = url.pathname.replace(/\/+$/, '');

  let body;
  if (req.method === 'POST' && req.headers.get('content-type')?.includes('application/json')) {
    try { body = await req.json(); } catch { return json(400, { error: 'Invalid JSON body' }, aco); }
  } else body = {};

  try {
    switch (path) {
      case '/api/auth/request': {
        const { email } = body;
        if (!email || !String(email).includes('@')) return json(400, { error: 'Enter a valid email address.' }, aco);
        const result = await requestCode(email, { sendCode, dev: DEV });
        return json(200, result, aco);
      }
      case '/api/auth/verify': {
        const { email, code } = body;
        if (!email || !code) return json(400, { error: 'Email and code are required.' }, aco);
        const { token, email: e } = await verifyCode(email, code);
        return json(200, { token, email: e }, aco);
      }
      case '/api/auth/session': {
        const { token } = body;
        if (!token) return json(400, { error: 'Token is required.' }, aco);
        const { email, expires } = await getSession(token);
        return json(200, { email, expires }, aco);
      }
      case '/api/auth/signout': {
        const { token } = body;
        if (!token) return json(400, { error: 'Token is required.' }, aco);
        await signOut(token);
        return json(200, { ok: true }, aco);
      }
      case '/api/vault/sync': {
        const { token, ciphertext, revision } = body;
        if (!token || ciphertext === undefined || revision === undefined) {
          return json(400, { error: 'token, ciphertext and revision are required.' }, aco);
        }
        const result = await syncVault(token, { ciphertext, revision: Number(revision) });
        return json(200, result, aco);
      }
      case '/api/vault': {
        if (req.method !== 'GET') return json(405, { error: 'Method not allowed.' }, aco);
        const token = url.searchParams.get('token');
        if (!token) return json(400, { error: 'Token is required.' }, aco);
        const result = await getVault(token);
        return json(200, result, aco);
      }
      case '/api/auth/delete': {
        const { token } = body;
        if (!token) return json(400, { error: 'Token is required.' }, aco);
        await deleteAccount(token);
        return json(200, { ok: true }, aco);
      }
      default:
        return json(404, { error: 'Not found.' }, aco);
    }
  } catch (err) {
    const status = /expired|No such session/.test(err.message) ? 401 : 400;
    return json(status, { error: err.message || 'Request failed.' }, aco);
  }
};

function json(status, obj, origin) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      'content-type': 'application/json',
      'Access-Control-Allow-Origin': origin,
      'Vary': 'Origin',
    },
  });
}
