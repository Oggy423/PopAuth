import assert from 'node:assert/strict';
import { createVault } from '../www/js/vault.js';
import {
  createVaultV2, unlockVaultV2, unlockWithRecovery, unlockAny, saveVaultV2, setPasswordV2, newRecoveryV2,
  formatRecoveryCode, parseRecoveryCode, isV2,
} from '../www/js/vault.js';

let passed = 0;
async function test(name, fn) {
  try { await fn(); passed++; console.log('  ok  ' + name); } catch (e) { console.error('FAIL  ' + name + '\n      ' + e.message); process.exitCode = 1; }
}
const FAST = 1000;
const entries = [{ id: '1', issuer: 'A', account: 'a', secret: 'JBSWY3DP', algorithm: 'SHA1', digits: 6, period: 30 }];

console.log('vault v2');
await test('password opens the vault', async () => {
  const { record } = await createVaultV2('hunter22', entries, FAST);
  assert.ok(isV2(record));
  assert.deepEqual((await unlockVaultV2('hunter22', record)).entries, entries);
});
await test('wrong password is rejected', async () => {
  const { record } = await createVaultV2('hunter22', entries, FAST);
  await assert.rejects(() => unlockVaultV2('nope-nope', record), /Wrong password/);
});
await test('recovery code opens the vault, in any spelling', async () => {
  const { record, recoveryCode } = await createVaultV2('hunter22', entries, FAST);
  assert.match(recoveryCode, /^([A-Z2-7]{4}-){7}[A-Z2-7]{4}$/);
  assert.deepEqual((await unlockWithRecovery(recoveryCode, record)).entries, entries);
  assert.deepEqual((await unlockWithRecovery(recoveryCode.toLowerCase().replace(/-/g, ' '), record)).entries, entries);
});
await test('wrong or malformed recovery code is rejected', async () => {
  const { record } = await createVaultV2('hunter22', entries, FAST);
  const other = (await createVaultV2('x-pass-word', [], FAST)).recoveryCode;
  await assert.rejects(() => unlockWithRecovery(other, record), /not right/);
  await assert.rejects(() => unlockWithRecovery('ABCD-EFGH', record), /32 letters/);
});
await test('recovery code parse round trip', () => {
  const bytes = new Uint8Array(20).map((_, i) => i * 7 + 1);
  assert.deepEqual(parseRecoveryCode(formatRecoveryCode(bytes)), bytes);
});
await test('nothing readable is stored', async () => {
  const { record } = await createVaultV2('hunter22', entries, FAST);
  assert.ok(!JSON.stringify(record).includes('JBSWY3DP'));
});
await test('saving keeps both unlock methods working', async () => {
  const { record, session, recoveryCode } = await createVaultV2('hunter22', entries, FAST);
  const more = [...entries, { ...entries[0], id: '2' }];
  const rec2 = await saveVaultV2(session, more);
  assert.notEqual(rec2.iv, record.iv);
  assert.equal((await unlockVaultV2('hunter22', rec2)).entries.length, 2);
  assert.equal((await unlockWithRecovery(recoveryCode, rec2)).entries.length, 2);
});
await test('forgotten password: recovery code sets a new one', async () => {
  const { record, recoveryCode } = await createVaultV2('old-password', entries, FAST);
  const opened = await unlockWithRecovery(recoveryCode, record);
  const { record: rec2 } = await setPasswordV2(opened.session, 'brand-new-pass', opened.entries, FAST);
  assert.equal((await unlockVaultV2('brand-new-pass', rec2)).entries.length, 1);
  await assert.rejects(() => unlockVaultV2('old-password', rec2), /Wrong password/);
  assert.equal((await unlockWithRecovery(recoveryCode, rec2)).entries.length, 1, 'recovery code still works');
});
await test('new recovery code replaces the old one', async () => {
  const { record, session, recoveryCode } = await createVaultV2('hunter22', entries, FAST);
  const n = await newRecoveryV2(session, entries);
  assert.notEqual(n.recoveryCode, recoveryCode);
  assert.equal((await unlockWithRecovery(n.recoveryCode, n.record)).entries.length, 1);
  await assert.rejects(() => unlockWithRecovery(recoveryCode, n.record), /not right/);
  assert.equal((await unlockVaultV2('hunter22', n.record)).entries.length, 1);
  void record;
});
await test('tampering is detected', async () => {
  const { record } = await createVaultV2('hunter22', entries, FAST);
  const b = Buffer.from(record.data, 'base64'); b[0] ^= 1;
  await assert.rejects(() => unlockVaultV2('hunter22', { ...record, data: b.toString('base64') }));
});

console.log('upgrade from the installed version');
await test('an old vault opens with the same password and is upgraded without losing accounts', async () => {
  const { record: old } = await createVault('my-old-pass', entries, FAST);
  const r = await unlockAny('my-old-pass', old);
  assert.deepEqual(r.entries, entries);
  assert.ok(r.upgraded && isV2(r.upgraded.record));
  assert.deepEqual((await unlockVaultV2('my-old-pass', r.upgraded.record)).entries, entries);
  assert.deepEqual((await unlockWithRecovery(r.upgraded.recoveryCode, r.upgraded.record)).entries, entries);
});
await test('wrong password on an old vault still fails', async () => {
  const { record: old } = await createVault('my-old-pass', entries, FAST);
  await assert.rejects(() => unlockAny('wrong-pass', old), /Wrong password/);
});
await test('an already-upgraded vault opens normally', async () => {
  const { record } = await createVaultV2('pw-pw-pw-pw', entries, FAST);
  const r = await unlockAny('pw-pw-pw-pw', record);
  assert.equal(r.upgraded, undefined);
  assert.equal(r.entries.length, 1);
});

console.log(`\n${passed} passed${process.exitCode ? ', some FAILED' : ''}`);
