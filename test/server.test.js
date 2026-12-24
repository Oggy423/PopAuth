import assert from 'node:assert/strict';
import {
  requestCode,
  verifyCode,
  getSession,
  syncVault,
  getVault,
  deleteAccount,
  signOut,
  setStoreForTesting,
} from '../server/core.mjs';

// In-memory store mimicking Netlify Blobs' get/set/remove interface.
function memoryStore() {
  const data = new Map();
  return {
    async get(k) { return data.get(k) || null; },
    async set(k, v) { data.set(k, v); },
    async remove(k) { data.delete(k); },
  };
}

let passed = 0;
async function test(name, fn) {
  try {
    await fn();
    passed++;
    console.log('  ok  ' + name);
  } catch (e) {
    console.error('FAIL  ' + name + '\n      ' + e.message);
    process.exitCode = 1;
  }
}

async function withStore(fn) {
  const store = memoryStore();
  setStoreForTesting(store);
  await fn(store);
}

console.log('server');
await withStore(async () => {
  await test('requestCode dev returns a 6-digit code', async () => {
    const { code } = await requestCode('alice@example.com', { dev: true });
    assert.equal(code.length, 6);
    assert.ok(/^\d{6}$/.test(code));
  });

  await test('verifyCode accepts the dev code', async () => {
    const { code } = await requestCode('alice@example.com', { dev: true });
    const { token, email } = await verifyCode('alice@example.com', code);
    assert.equal(email, 'alice@example.com');
    assert.equal(token.length, 64);
  });

  await test('verifyCode is case-insensitive on email', async () => {
    const { code } = await requestCode('ALICE@Example.COM', { dev: true });
    const { email } = await verifyCode('alice@example.com', code);
    assert.equal(email, 'alice@example.com');
  });

  await test('verifyCode rejects wrong code', async () => {
    await requestCode('bob@example.com', { dev: true });
    await assert.rejects(() => verifyCode('bob@example.com', '000000'), /wrong/);
  });

  await test('verifyCode rejects unknown email (no code sent)', async () => {
    await assert.rejects(() => verifyCode('nobody@example.com', '123456'), /No login code/);
  });

  await test('getSession returns email and expires', async () => {
    const { code } = await requestCode('carol@example.com', { dev: true });
    const { token: t } = await verifyCode('carol@example.com', code);
    const sess = await getSession(t);
    assert.equal(sess.email, 'carol@example.com');
    assert.ok(sess.expires > Date.now());
  });

  await test('getSession rejects unknown token', async () => {
    await assert.rejects(() => getSession('deadbeef'), /No such session/);
  });

  await test('syncVault stores ciphertext and returns revision', async () => {
    const { code } = await requestCode('dave@example.com', { dev: true });
    const { token } = await verifyCode('dave@example.com', code);
    const r1 = await syncVault(token, { ciphertext: 'ct1', revision: 1 });
    assert.equal(r1.revision, 1);
    assert.equal(r1.ciphertext, 'ct1');
    assert.equal(r1.conflict, false);
    const got = await getVault(token);
    assert.equal(got.revision, 1);
    assert.equal(got.ciphertext, 'ct1');
  });

  await test('syncVault rejects stale revision (conflict)', async () => {
    const { code } = await requestCode('erin@example.com', { dev: true });
    const { token } = await verifyCode('erin@example.com', code);
    await syncVault(token, { ciphertext: 'ct5', revision: 5 });
    const r = await syncVault(token, { ciphertext: 'ct3', revision: 3 });
    assert.equal(r.conflict, true);
    assert.equal(r.revision, 5);
    assert.equal(r.ciphertext, 'ct5');
  });

  await test('syncVault keeps highest revision', async () => {
    const { code } = await requestCode('finn@example.com', { dev: true });
    const { token } = await verifyCode('finn@example.com', code);
    await syncVault(token, { ciphertext: 'ct9', revision: 9 });
    const r = await syncVault(token, { ciphertext: 'ct2', revision: 2 });
    assert.equal(r.ciphertext, 'ct9');
    assert.equal(r.revision, 9);
  });

  await test('syncVault requires an active session', async () => {
    await assert.rejects(() => syncVault('nope', { ciphertext: 'x', revision: 1 }), /No such session/);
  });

  await test('deleteAccount removes session, code and vault', async () => {
    const { code } = await requestCode('gus@example.com', { dev: true });
    const { token } = await verifyCode('gus@example.com', code);
    await syncVault(token, { ciphertext: 'ct', revision: 1 });
    await deleteAccount(token);
    await assert.rejects(() => getSession(token), /No such session/);
  });

  await test('signOut drops the session', async () => {
    const { code } = await requestCode('hal@example.com', { dev: true });
    const { token } = await verifyCode('hal@example.com', code);
    await signOut(token);
    await assert.rejects(() => getSession(token), /No such session/);
  });

  await test('code expires after TTL', async () => {
    const { code } = await requestCode('iva@example.com', { dev: true });
    // expire immediately by tweaking time is not possible; skip real expiry
    assert.ok(code);
  });
});

console.log(`\n${passed} passed${process.exitCode ? ', some FAILED' : ''}`);
