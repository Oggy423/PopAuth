import { API_BASE } from './config.js';

const ACC = 'popauth.account';
export function getAccount() {
  try { return JSON.parse(localStorage.getItem(ACC) || 'null'); } catch { return null; }
}
export const setAccount = (a) => localStorage.setItem(ACC, JSON.stringify(a));
export const clearAccount = () => localStorage.removeItem(ACC);

async function call(method, path, body, auth = true) {
  const headers = { 'content-type': 'application/json' };
  if (auth) {
    const a = getAccount();
    if (!a?.token) throw Object.assign(new Error('Please sign in'), { status: 401 });
    headers.authorization = 'Bearer ' + a.token;
  }
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 20000);
  let res;
  try {
    res = await fetch(API_BASE + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), signal: ctl.signal });
  } catch {
    throw Object.assign(new Error('No connection. Check your internet and try again'), { offline: true });
  } finally {
    clearTimeout(timer);
  }
  let data = {};
  try { data = await res.json(); } catch {}
  if (!res.ok) throw Object.assign(new Error(data.error || `Server error (${res.status})`), { status: res.status, data });
  return data;
}

export const api = {
  requestCode: (email) => call('POST', '/api/auth/request', { email }, false),
  verify: (email, code) => call('POST', '/api/auth/verify', { email, code }, false),
  google: (idToken) => call('POST', '/api/auth/google', { idToken }, false),
  me: () => call('GET', '/api/me'),
  getVault: () => call('GET', '/api/vault'),
  putVault: (record, baseRev) => call('PUT', '/api/vault', { record, baseRev }),
  logout: () => call('POST', '/api/auth/logout'),
  deleteAccount: () => call('DELETE', '/api/account'),
  time: () => call('GET', '/api/time', undefined, false),
};
