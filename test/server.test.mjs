import assert from 'node:assert/strict';
import { createApi, normalizeEmail } from '../server/core.mjs';

let passed = 0;
async function test(name, fn) {
  try { await fn(); passed++; console.log('  ok  ' + name); } catch (e) { console.error('FAIL  ' + name + '\n      ' + e.stack.split('\n').slice(0, 3).join('\n      ')); process.exitCode = 1; }
}

function setup(extra = {}) {
  const data = new Map();
  const sent = [];
  let clock = 1_000_000_000_000;
  const store = { get: async (k) => (data.has(k) ? structuredClone(data.get(k)) : null), set: async (k, v) => void data.set(k, structuredClone(v)), delete: async (k) => void data.delete(k) };
  const mailer = { sendCode: async (to, code) => { if (extra.failMail) throw new Error('smtp down'); sent.push({ to, code }); } };
  const handle = createApi({ store, mailer, now: () => clock, allowedOrigins: ['https://localhost'], ...extra.api });
  const call = async (method, path, body, token, origin) => {
    const headers = { 'content-type': 'application/json' };
    if (token) headers.authorization = 'Bearer ' + token;
    if (origin) headers.origin = origin;
    const res = await handle(new Request('https://x.test' + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) }));
    return { status: res.status, body: res.status === 204 ? null : await res.json(), headers: res.headers };
  };
  return { data, sent, call, tick: (ms) => (clock += ms) };
}

async function signIn(s, email = 'a@b.co') {
  await s.call('POST', '/api/auth/request', { email });
  const code = s.sent[s.sent.length - 1].code;
  return (await s.call('POST', '/api/auth/verify', { email, code })).body;
}

const vault = (n = 'x') => ({ v: 2, iv: 'aXY=', data: n });

console.log('sign in');
await test('email is validated and normalised', () => {
  assert.equal(normalizeEmail('  Me@Example.COM '), 'me@example.com');
  for (const bad of ['', 'nope', 'a@b', '@x.co', 'a b@c.co', 'x'.repeat(300) + '@a.co', null]) assert.equal(normalizeEmail(bad), null);
});
await test('a code is emailed and signs the user in; new accounts are flagged', async () => {
  const s = setup();
  const r = await s.call('POST', '/api/auth/request', { email: 'New@User.com' });
  assert.equal(r.status, 200);
  assert.equal(s.sent.length, 1);
  assert.equal(s.sent[0].to, 'new@user.com');
  assert.match(s.sent[0].code, /^\d{6}$/);
  const v = await s.call('POST', '/api/auth/verify', { email: 'new@user.com', code: s.sent[0].code });
  assert.equal(v.status, 200);
  assert.equal(v.body.isNew, true);
  assert.equal(v.body.hasVault, false);
  assert.match(v.body.token, /^[0-9a-f]{64}$/);
  const again = await signIn(s, 'new@user.com');
  assert.equal(again.isNew, false);
});
await test('a code works once', async () => {
  const s = setup();
  await s.call('POST', '/api/auth/request', { email: 'a@b.co' });
  const { code } = s.sent[0];
  assert.equal((await s.call('POST', '/api/auth/verify', { email: 'a@b.co', code })).status, 200);
  assert.equal((await s.call('POST', '/api/auth/verify', { email: 'a@b.co', code })).status, 400);
});
await test('wrong codes are limited to 5 tries, then even the right one is refused', async () => {
  const s = setup();
  await s.call('POST', '/api/auth/request', { email: 'a@b.co' });
  const good = s.sent[0].code;
  const wrong = good === '000000' ? '111111' : '000000';
  for (let i = 0; i < 5; i++) assert.equal((await s.call('POST', '/api/auth/verify', { email: 'a@b.co', code: wrong })).status, 400);
  const r = await s.call('POST', '/api/auth/verify', { email: 'a@b.co', code: good });
  assert.equal(r.status, 400);
});
await test('a code expires after 10 minutes', async () => {
  const s = setup();
  await s.call('POST', '/api/auth/request', { email: 'a@b.co' });
  s.tick(10 * 60 * 1000 + 1);
  assert.equal((await s.call('POST', '/api/auth/verify', { email: 'a@b.co', code: s.sent[0].code })).status, 400);
});
await test('asking again too fast, or more than 5 times an hour, is refused', async () => {
  const s = setup();
  assert.equal((await s.call('POST', '/api/auth/request', { email: 'a@b.co' })).status, 200);
  assert.equal((await s.call('POST', '/api/auth/request', { email: 'a@b.co' })).status, 429);
  for (let i = 0; i < 4; i++) { s.tick(31_000); assert.equal((await s.call('POST', '/api/auth/request', { email: 'a@b.co' })).status, 200); }
  s.tick(31_000);
  assert.equal((await s.call('POST', '/api/auth/request', { email: 'a@b.co' })).status, 429);
  s.tick(3600 * 1000);
  assert.equal((await s.call('POST', '/api/auth/request', { email: 'a@b.co' })).status, 200);
});
await test('a new code replaces the old one', async () => {
  const s = setup();
  await s.call('POST', '/api/auth/request', { email: 'a@b.co' });
  s.tick(31_000);
  await s.call('POST', '/api/auth/request', { email: 'a@b.co' });
  const [first, second] = s.sent.map((m) => m.code);
  if (first !== second) assert.equal((await s.call('POST', '/api/auth/verify', { email: 'a@b.co', code: first })).status, 400);
  assert.equal((await s.call('POST', '/api/auth/verify', { email: 'a@b.co', code: second })).status, 200);
});
await test('the answer does not reveal whether an account exists', async () => {
  const s = setup();
  await signIn(s, 'known@x.co');
  s.tick(40_000);
  const known = await s.call('POST', '/api/auth/request', { email: 'known@x.co' });
  const unknown = await s.call('POST', '/api/auth/request', { email: 'unknown@x.co' });
  assert.deepEqual(known.body, unknown.body);
});
await test('email failure gives a clear error', async () => {
  const s = setup({ failMail: true });
  const r = await s.call('POST', '/api/auth/request', { email: 'a@b.co' });
  assert.equal(r.status, 502);
});
await test('codes and tokens are not stored in plain text', async () => {
  const s = setup();
  const sess = await signIn(s);
  const dump = JSON.stringify([...s.data.entries()]);
  assert.ok(!dump.includes(sess.token));
  assert.ok(!dump.includes(s.sent[0].code + '"'));
});

console.log('sessions and vault');
await test('requests without a valid session are refused', async () => {
  const s = setup();
  assert.equal((await s.call('GET', '/api/me')).status, 401);
  assert.equal((await s.call('GET', '/api/me', undefined, 'f'.repeat(64))).status, 401);
  assert.equal((await s.call('GET', '/api/me', undefined, 'not-a-token')).status, 401);
});
await test('a session expires after 90 days', async () => {
  const s = setup();
  const { token } = await signIn(s);
  assert.equal((await s.call('GET', '/api/me', undefined, token)).status, 200);
  s.tick(91 * 24 * 3600 * 1000);
  assert.equal((await s.call('GET', '/api/me', undefined, token)).status, 401);
});
await test('save and load the encrypted vault, with conflict detection', async () => {
  const s = setup();
  const { token } = await signIn(s);
  assert.equal((await s.call('GET', '/api/vault', undefined, token)).status, 404);
  const put1 = await s.call('PUT', '/api/vault', { record: vault('one'), baseRev: 0 }, token);
  assert.equal(put1.body.rev, 1);
  const got = await s.call('GET', '/api/vault', undefined, token);
  assert.equal(got.body.record.data, 'one');
  const stale = await s.call('PUT', '/api/vault', { record: vault('two'), baseRev: 0 }, token);
  assert.equal(stale.status, 409);
  assert.equal(stale.body.record.data, 'one');
  assert.equal((await s.call('PUT', '/api/vault', { record: vault('two'), baseRev: 1 }, token)).body.rev, 2);
  assert.equal((await s.call('GET', '/api/me', undefined, token)).body.hasVault, true);
});
await test('a second device sees the same vault', async () => {
  const s = setup();
  const a = await signIn(s);
  await s.call('PUT', '/api/vault', { record: vault('shared'), baseRev: 0 }, a.token);
  s.tick(40_000);
  const b = await signIn(s);
  assert.equal(b.hasVault, true);
  assert.equal((await s.call('GET', '/api/vault', undefined, b.token)).body.record.data, 'shared');
});
await test('bad or oversized vaults are refused', async () => {
  const s = setup();
  const { token } = await signIn(s);
  assert.equal((await s.call('PUT', '/api/vault', { record: { hello: 1 }, baseRev: 0 }, token)).status, 400);
  assert.equal((await s.call('PUT', '/api/vault', { record: vault('x'.repeat(1_100_000)), baseRev: 0 }, token)).status, 413);
});
await test('one account cannot read another account\'s vault', async () => {
  const s = setup();
  const a = await signIn(s, 'a@x.co');
  await s.call('PUT', '/api/vault', { record: vault('secret-a'), baseRev: 0 }, a.token);
  s.tick(40_000);
  const b = await signIn(s, 'b@x.co');
  assert.equal((await s.call('GET', '/api/vault', undefined, b.token)).status, 404);
});
await test('sign out ends only that session', async () => {
  const s = setup();
  const a = await signIn(s);
  s.tick(40_000);
  const b = await signIn(s);
  await s.call('POST', '/api/auth/logout', {}, a.token);
  assert.equal((await s.call('GET', '/api/me', undefined, a.token)).status, 401);
  assert.equal((await s.call('GET', '/api/me', undefined, b.token)).status, 200);
});
await test('deleting the account removes everything and signs out every device', async () => {
  const s = setup();
  const a = await signIn(s);
  await s.call('PUT', '/api/vault', { record: vault('x'), baseRev: 0 }, a.token);
  s.tick(40_000);
  const b = await signIn(s);
  assert.equal((await s.call('DELETE', '/api/account', undefined, b.token)).status, 200);
  assert.equal((await s.call('GET', '/api/me', undefined, a.token)).status, 401);
  assert.equal((await s.call('GET', '/api/me', undefined, b.token)).status, 401);
  assert.equal(s.data.size, 0, 'nothing is left in storage');
});
await test('only the 20 newest sessions are kept', async () => {
  const s = setup();
  const first = await signIn(s);
  for (let i = 0; i < 20; i++) { s.tick(40_000); await signIn(s); }
  assert.equal((await s.call('GET', '/api/me', undefined, first.token)).status, 401);
});

console.log('google, cors, misc');
await test('Google sign-in is off until configured', async () => {
  const s = setup();
  assert.equal((await s.call('POST', '/api/auth/google', { idToken: 'x' })).status, 501);
});
await test('Google sign-in accepts a verified email only', async () => {
  const s = setup({ api: { googleVerifier: async (t) => (t === 'good' ? { email: 'G@x.co', emailVerified: true } : t === 'unverified' ? { email: 'g@x.co', emailVerified: false } : Promise.reject(new Error('bad'))) } });
  const ok = await s.call('POST', '/api/auth/google', { idToken: 'good' });
  assert.equal(ok.status, 200);
  assert.equal(ok.body.email, 'g@x.co');
  assert.equal((await s.call('POST', '/api/auth/google', { idToken: 'unverified' })).status, 401);
  assert.equal((await s.call('POST', '/api/auth/google', { idToken: 'forged' })).status, 401);
});
await test('CORS: only the app origin is allowed, preflight works', async () => {
  const s = setup();
  const pre = await s.call('OPTIONS', '/api/vault', undefined, undefined, 'https://localhost');
  assert.equal(pre.status, 204);
  assert.equal(pre.headers.get('access-control-allow-origin'), 'https://localhost');
  const evil = await s.call('GET', '/api/time', undefined, undefined, 'https://evil.example');
  assert.equal(evil.headers.get('access-control-allow-origin'), null);
});
await test('time endpoint, unknown routes and bad JSON', async () => {
  const s = setup();
  assert.equal((await s.call('GET', '/api/time')).body.now, 1_000_000_000_000);
  assert.equal((await s.call('GET', '/api/nope')).status, 404);
  const res = await createApi({ store: { get: async () => null, set: async () => {}, delete: async () => {} }, mailer: {} })(new Request('https://x.test/api/auth/request', { method: 'POST', body: '{nope' }));
  assert.equal(res.status, 400);
});

console.log(`\n${passed} passed${process.exitCode ? ', some FAILED' : ''}`);
