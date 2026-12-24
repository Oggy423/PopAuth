// PopAuth cloud API wrapper. All endpoints are JSON and use the API_BASE from config.js.
// All endpoints are POST except for vault GET.
import CONFIG from './config.js';
import { requestCode, verifyCode, getSession, syncVault, getVault, deleteAccount, signOut } from '../server/core.mjs';
import { sendCode } from '../server/mailer.mjs';

// Helper: send a JSON request to the server
async function postJson(url, data) {
  const res = await fetch(CONFIG.API_BASE + url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data),
  });
  return res.ok ? await res.json() : await res.json().then(e => { throw e; });
}

async function getJson(url) {
  const res = await fetch(CONFIG.API_BASE + url);
  return res.ok ? await res.json() : await res.json().then(e => { throw e; });
}

// ---------- Public API ----------

// Request a 6-digit login code. Returns { code } in dev (NETLIFY_DEV=1), else just ok.
export async function requestCode(email) {
  if (process.env.NETLIFY_DEV === '1' || process.env.NODE_ENV === 'development') {
    // In dev, we just return a code (no email needed)
    return { code: '123456' };
  }
  return requestCode(email, { sendCode, dev: process.env.NETLIFY_DEV === '1' });
}

// Verify a 6-digit code. Returns { token, email } on success.
export async function verifyCode(email, code) {
  return verifyCode(email, code);
}

// Check a session token. Returns { email, expires } or throws.
export async function getSession(token) {
  return getSession(token);
}

// Sign out: just drop the session.
export async function signOut(token) {
  return signOut(token);
}

// Sync the encrypted vault. `ciphertext` is the blob data (base64); `revision` is a number.
export async function syncVault(token, { ciphertext, revision }) {
  return syncVault(token, { ciphertext, revision });
}

// Fetch the stored encrypted vault (and its revision) for the session.
export async function getVault(token) {
  return getVault(token);
}

// Delete the account: code, session and vault.
export async function deleteAccount(token) {
  return deleteAccount(token);
}