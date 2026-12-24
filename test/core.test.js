import assert from 'node:assert/strict';
import { base32Decode } from '../www/js/base32.js';
import { totp, hotp, parseOtpauth, buildOtpauth, secondsRemaining } from '../www/js/totp.js';
import { createVault, unlockVault, saveVault, exportBackup, importBackup, mergeEntries } from '../www/js/vault.js';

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

// RFC 6238 Appendix B secrets (ASCII) encoded as base32
const b32 = (s) => {
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const c of Buffer.from(s)) bits += c.toString(2).padStart(8, '0');
  let out = '';
  for (let i = 0; i < bits.length; i += 5) out += A[parseInt(bits.slice(i, i + 5).padEnd(5, '0'), 2)];
  return out;
};
const S1 = b32('12345678901234567890');
const S256 = b32('12345678901234567890123456789012');
const S512 = b32('1234567890123456789012345678901234567890123456789012345678901234');

const vectors = [
  [59, '94287082', '46119246', '90693936'],
  [1111111109, '07081804', '68084774', '25091201'],
  [1111111111, '14050471', '67062674', '99943326'],
  [1234567890, '89005924', '91819424', '93441116'],
  [2000000000, '69279037', '90698825', '38618901'],
  [20000000000, '65353130', '77737706', '47863826'],
];

console.log('TOTP');
await test('base32 decodes known value', () => {
  assert.equal(Buffer.from(base32Decode('JBSWY3DPEHPK3PXP')).toString('hex'), '48656c6c6f21deadbeef');
});
await test('base32 rejects bad characters', () => {
  assert.throws(() => base32Decode('ABC1!'));
});
for (const [t, s1, s256, s512] of vectors) {
  await test(`RFC 6238 vector t=${t}`, async () => {
    assert.equal(await totp(S1, { time: t * 1000, digits: 8, algorithm: 'SHA1' }), s1);
    assert.equal(await totp(S256, { time: t * 1000, digits: 8, algorithm: 'SHA256' }), s256);
    assert.equal(await totp(S512, { time: t * 1000, digits: 8, algorithm: 'SHA512' }), s512);
  });
}
await test('RFC 4226 HOTP vector counter 0..2', async () => {
  const exp = ['755224', '287082', '359152'];
  for (let i = 0; i < 3; i++) assert.equal(await hotp(S1, i), exp[i]);
});
await test('secondsRemaining', () => {
  assert.equal(secondsRemaining(30, 0), 30);
  assert.equal(secondsRemaining(30, 29000), 1);
  assert.equal(secondsRemaining(30, 30000), 30);
});

console.log('otpauth');
await test('parse full URI', () => {
  const e = parseOtpauth('otpauth://totp/GitHub:me%40mail.com?secret=jbsw y3dp&issuer=GitHub&digits=8&period=60&algorithm=sha256'.replace(' ', ''));
  assert.deepEqual(e, { issuer: 'GitHub', account: 'me@mail.com', secret: 'JBSWY3DP', algorithm: 'SHA256', digits: 8, period: 60, type: 'totp', counter: undefined });
});
await test('issuer from label when missing in query', () => {
  const e = parseOtpauth('otpauth://totp/Acme:bob?secret=JBSWY3DP');
  assert.equal(e.issuer, 'Acme');
  assert.equal(e.account, 'bob');
});
await test('rejects garbage', () => {
  assert.throws(() => parseOtpauth('hello'));
  assert.throws(() => parseOtpauth('otpauth://totp/x'));
});
await test('parses HOTP links', () => {
  const e = parseOtpauth('otpauth://hotp/C?secret=JBSWY3DP');
  assert.equal(e.type, 'hotp');
  assert.equal(e.counter, 0);
  assert.equal(e.period, undefined);
});
await test('parses HOTP with counter', () => {
  const e = parseOtpauth('otpauth://hotp/C?secret=JBSWY3DP&counter=42');
  assert.equal(e.counter, 42);
});
await test('build then parse round trip TOTP', () => {
  const e = { issuer: 'My Site', account: 'a b@c.com', secret: 'JBSWY3DP', algorithm: 'SHA512', digits: 8, period: 45 };
  const parsed = parseOtpauth(buildOtpauth(e));
  assert.equal(parsed.issuer, e.issuer);
  assert.equal(parsed.account, e.account);
  assert.equal(parsed.secret, e.secret);
  assert.equal(parsed.algorithm, e.algorithm);
  assert.equal(parsed.digits, e.digits);
  assert.equal(parsed.period, e.period);
  assert.equal(parsed.type, 'totp');
});
await test('build then parse round trip HOTP', () => {
  const e = { issuer: 'My Site', account: 'hotp@acct', secret: 'JBSWY3DP', algorithm: 'SHA1', digits: 6, type: 'hotp', counter: 7 };
  const parsed = parseOtpauth(buildOtpauth(e));
  assert.equal(parsed.type, 'hotp');
  assert.equal(parsed.counter, 7);
  assert.equal(parsed.secret, e.secret);
});

console.log('vault');
const FAST = 1000; // low iterations only for test speed
const entries = [{ id: '1', issuer: 'A', account: 'a', secret: 'JBSWY3DP', algorithm: 'SHA1', digits: 6, period: 30 }];

await test('vault create/unlock round trip', async () => {
  const { record } = await createVault('hunter2', entries, FAST);
  const out = await unlockVault('hunter2', record);
  assert.deepEqual(out.entries, entries);
});
await test('vault wrong password fails', async () => {
  const { record } = await createVault('hunter2', entries, FAST);
  await assert.rejects(() => unlockVault('nope', record), /Wrong password/);
});
await test('vault ciphertext does not contain secret', async () => {
  const { record } = await createVault('hunter2', entries, FAST);
  assert.ok(!JSON.stringify(record).includes('JBSWY3DP'));
});
await test('vault tampering is detected', async () => {
  const { record } = await createVault('hunter2', entries, FAST);
  const bytes = Buffer.from(record.data, 'base64');
  bytes[0] ^= 1;
  await assert.rejects(() => unlockVault('hunter2', { ...record, data: bytes.toString('base64') }));
});
await test('saveVault re-encrypts with same key and fresh iv', async () => {
  const { record, key } = await createVault('pw', entries, FAST);
  const more = [...entries, { ...entries[0], id: '2' }];
  const rec2 = await saveVault(key, record.salt, record.iter, more);
  assert.notEqual(rec2.iv, record.iv);
  assert.equal((await unlockVault('pw', rec2)).entries.length, 2);
});
await test('backup export/import round trip', async () => {
  const file = await exportBackup(entries, 'backup-pass', FAST);
  assert.ok(!file.includes('JBSWY3DP'));
  assert.deepEqual(await importBackup(file, 'backup-pass'), entries);
});
await test('backup wrong password / wrong file', async () => {
  const file = await exportBackup(entries, 'backup-pass', FAST);
  await assert.rejects(() => importBackup(file, 'bad'), /Wrong password/);
  await assert.rejects(() => importBackup('{"x":1}', 'bad'), /not a PopAuth backup/);
  await assert.rejects(() => importBackup('not json', 'bad'), /not a PopAuth backup/);
});
await test('vault record cannot be opened as a backup (domain separation)', async () => {
  const { record } = await createVault('pw', entries, FAST);
  await assert.rejects(() => importBackup(JSON.stringify({ ...record, app: 'myauth-backup' }), 'pw'));
});
await test('mergeEntries skips duplicates', () => {
  const r = mergeEntries(entries, [entries[0], { ...entries[0], id: '9', account: 'other' }]);
  assert.equal(r.addedCount, 1);
  assert.equal(r.skipped, 1);
  assert.equal(r.merged.length, 2);
});

console.log(`\n${passed} passed${process.exitCode ? ', some FAILED' : ''}`);
