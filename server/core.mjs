// PopAuth server core: login-by-code, sessions, encrypted vault sync.
// The server only ever stores ciphertext. It never sees the vault password
// or the recovery code. Uses Netlify Blobs for storage.
import { getStore } from '@netlify/blobs';

const CODE_TTL_MS = 10 * 60 * 1000;   // 6-digit login code lives 10 minutes
const SESSION_TTL_MS = 90 * 24 * 60 * 60 * 1000; // sessions last 90 days
const CODE_LEN = 6;

let storeImpl;
export function initStore() {
  if (!storeImpl) storeImpl = getStore('popauth', { siteID: process.env.NETLIFY_SITE_ID });
  return storeImpl;
}

// Test hook: inject an in-memory store ({get, set, remove}) instead of Netlify Blobs.
export function setStoreForTesting(store) {
  storeImpl = store;
}

function now() { return Date.now(); }

function codeKey(email) { return `code:${String(email).toLowerCase()}`; }
function sessionKey(token) { return `session:${token}`; }
function vaultKey(email) { return `vault:${String(email).toLowerCase()}`; }
function store() { return initStore(); }

function randomCode() {
  let n = Math.floor(Math.random() * 10 ** CODE_LEN);
  return String(n).padStart(CODE_LEN, '0');
}

function randomToken() {
  const a = Array.from(crypto.getRandomValues(new Uint8Array(32)));
  return a.map((b) => b.toString(16).padStart(2, '0')).join('');
}

// ---------- Public API ----------

// Request a 6-digit login code. Returns { code } in dev (NETLIFY_DEV=1), else just ok.
export async function requestCode(email, { sendCode, dev = false } = {}) {
  const emailL = String(email).toLowerCase();
  const code = randomCode();
  const expires = now() + CODE_TTL_MS;
  await store().set(codeKey(emailL), JSON.stringify({ code, expires }), { contentType: 'application/json' });
  if (dev) return { code };
  await sendCode(emailL, code);
  return { ok: true };
}

// Verify a 6-digit code. Returns { token, email } on success.
export async function verifyCode(email, code) {
  const emailL = String(email).toLowerCase();
  const raw = await store().get(codeKey(emailL));
  if (!raw) throw new Error('No login code was sent to that address. Request one first.');
  let stored;
  try { stored = JSON.parse(raw); } catch { throw new Error('Login code is damaged. Request a new one.'); }
  if (now() > stored.expires) {
    await store().remove(codeKey(emailL));
    throw new Error('That login code has expired. Request a new one.');
  }
  if (String(stored.code) !== String(code)) throw new Error('That login code is wrong.');
  await store().remove(codeKey(emailL));

  const token = randomToken();
  const session = { email: emailL, created: now(), expires: now() + SESSION_TTL_MS };
  await store().set(sessionKey(token), JSON.stringify(session), { contentType: 'application/json' });
  return { token, email: emailL };
}

// Check a session token. Returns { email, expires } or throws.
export async function getSession(token) {
  const raw = await store().get(sessionKey(token));
  if (!raw) throw new Error('No such session.');
  let session;
  try { session = JSON.parse(raw); } catch { throw new Error('Session is damaged.'); }
  if (now() > session.expires) {
    await store().remove(sessionKey(token));
    throw new Error('Session expired. Sign in again.');
  }
  // bump expiry on activity
  session.expires = now() + SESSION_TTL_MS;
  await store().set(sessionKey(token), JSON.stringify(session), { contentType: 'application/json' });
  return { email: session.email, expires: session.expires };
}

// Sync the encrypted vault. `revision` is a monotonically increasing number;
// the store keeps the highest revision and returns it so clients can merge.
export async function syncVault(token, { ciphertext, revision }) {
  const { email } = await getSession(token);
  const key = vaultKey(email);
  const existingRaw = await store().get(key);
  let existing = { revision: 0 };
  if (existingRaw) {
    try { existing = JSON.parse(existingRaw); } catch { existing = { revision: 0 }; }
  }
  if (revision <= existing.revision) {
    // Client has an older (or equal) revision: return what the server holds.
    return { revision: existing.revision, ciphertext: existing.ciphertext, conflict: true };
  }
  await store().set(key, JSON.stringify({ email, ciphertext, revision: Number(revision), updated: now() }), { contentType: 'application/json' });
  return { revision: Number(revision), ciphertext, conflict: false };
}

// Fetch the stored encrypted vault (and its revision) for the session.
export async function getVault(token) {
  const { email } = await getSession(token);
  const raw = await store().get(vaultKey(email));
  if (!raw) return { revision: 0, ciphertext: null };
  let v;
  try { v = JSON.parse(raw); } catch { return { revision: 0, ciphertext: null }; }
  return { revision: v.revision || 0, ciphertext: v.ciphertext || null };
}

// Delete the account: code, session and vault.
export async function deleteAccount(token) {
  const { email } = await getSession(token);
  await store().remove(sessionKey(token));
  await store().remove(codeKey(email));
  await store().remove(vaultKey(email));
  return { ok: true };
}

// Sign out: just drop the session.
export async function signOut(token) {
  await store().remove(sessionKey(token));
  return { ok: true };
}
