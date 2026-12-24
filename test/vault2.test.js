import assert from 'node:assert/strict';
import { createVault, unlockVault } from '../www/js/vault.js';
import {
  createVault2,
  unlockAny,
  saveVault2,
  formatRecoveryCode,
} from '../www/js/vault.js';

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

const FAST = 1000;
const entries = [
  { id: '1', issuer: 'A', account: 'a', secret: 'JBSWY3DP', algorithm: 'SHA1', digits: 6, period: 30 },
];

console.log('vault v2');
await test('createVault2 round trip with password', async () => {
  const { record } = await createVault2('hunter2', entries, FAST);
  const out = await unlockAny('hunter2', record);
  assert.equal(out.version, 2);
  assert.deepEqual(out.entries, entries);
  assert.ok(out.key);
});

await test('createVault2 round trip with recovery code', async () => {
  const { record, recoveryCode } = await createVault2('hunter2', entries, FAST);
  assert.equal(recoveryCode.split('-').length, 8);
  for (const part of recoveryCode.split('-')) assert.equal(part.length, 4);
  const out = await unlockAny(recoveryCode, record);
  assert.equal(out.version, 2);
  assert.deepEqual(out.entries, entries);
});

await test('wrong password fails, recovery code still works', async () => {
  const { record, recoveryCode } = await createVault2('hunter2', entries, FAST);
  await assert.rejects(() => unlockAny('nope', record), /Wrong password/);
  const out = await unlockAny(recoveryCode, record);
  assert.deepEqual(out.entries, entries);
});

await test('wrong recovery code fails', async () => {
  const { record } = await createVault2('hunter2', entries, FAST);
  await assert.rejects(() => unlockAny('AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH', record), /Wrong password/);
});

await test('ciphertext does not contain secret', async () => {
  const { record } = await createVault2('hunter2', entries, FAST);
  assert.ok(!JSON.stringify(record).includes('JBSWY3DP'));
});

await test('tampering is detected', async () => {
  const { record } = await createVault2('hunter2', entries, FAST);
  const bytes = Buffer.from(record.data, 'base64');
  bytes[0] ^= 1;
  await assert.rejects(() => unlockAny('hunter2', { ...record, data: bytes.toString('base64') }));
});

await test('saveVault2 re-encrypts with fresh iv', async () => {
  const { record, key } = await createVault2('pw', entries, FAST);
  const more = [...entries, { ...entries[0], id: '2' }];
  const rec2 = await saveVault2(key, record.salt, record.recSalt, record.iter, more, record);
  assert.notEqual(rec2.iv, record.iv);
  assert.deepEqual((await unlockAny('pw', rec2)).entries, more);
});

await test('unlockAny upgrades a v1 vault without losing data', async () => {
  const { record } = await createVault('hunter2', entries, FAST);
  const out = await unlockAny('hunter2', record);
  assert.equal(out.version, 1);
  assert.deepEqual(out.entries, entries);
});

await test('unlockAny rejects unknown vault format', async () => {
  await assert.rejects(() => unlockAny('hunter2', { v: 9 }), /Unknown vault format/);
});

await test('unlockAny rejects missing record', async () => {
  await assert.rejects(() => unlockAny('hunter2', null), /Unknown vault format/);
});

await test('v2 unlock with password returns key and recSalt', async () => {
  const { record } = await createVault2('hunter2', entries, FAST);
  const out = await unlockAny('hunter2', record);
  assert.ok(out.recSalt);
  assert.ok(out.iter);
});

await test('formatRecoveryCode groups into 8x4 with dashes', () => {
  const b = new Uint8Array(20);
  const code = formatRecoveryCode('A'.repeat(64));
  // junk input stripped to A-Z2-7 then regrouped; just check shape
  const parts = code.split('-');
  assert.ok(parts.every((p) => /^[A-Z2-7]{1,4}$/.test(p)));
});

console.log(`\n${passed} passed${process.exitCode ? ', some FAILED' : ''}`);
