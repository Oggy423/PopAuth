import assert from 'node:assert/strict';
import { base32Encode, base32Decode } from '../www/js/base32.js';
import { parseGoogleMigration, parseAegis, parse2FAS, parseLinks, parseImportFile, normalizeEntry, isGoogleMigration } from '../www/js/importers.js';

let passed = 0;
function test(name, fn) {
  try { fn(); passed++; console.log('  ok  ' + name); } catch (e) { console.error('FAIL  ' + name + '\n      ' + e.message); process.exitCode = 1; }
}

// ---- tiny protobuf writer to build a real Google Authenticator export payload
const varint = (n) => { const o = []; while (n > 127) { o.push((n & 127) | 128); n = Math.floor(n / 128); } o.push(n); return o; };
const lenField = (f, bytes) => [...varint(f * 8 + 2), ...varint(bytes.length), ...bytes];
const intField = (f, v) => [...varint(f * 8), ...varint(v)];
const str = (s) => [...Buffer.from(s)];
function otpParam({ secret, name, issuer, algo = 1, digits = 1, type = 2 }) {
  return [...lenField(1, secret), ...lenField(2, str(name)), ...lenField(3, str(issuer)), ...intField(4, algo), ...intField(5, digits), ...intField(6, type)];
}
function migrationUri(params, { size = 1, index = 0 } = {}) {
  const body = [...params.flatMap((p) => lenField(1, otpParam(p))), ...intField(2, 1), ...intField(3, size), ...intField(4, index), ...intField(5, 12345)];
  return 'otpauth-migration://offline?data=' + encodeURIComponent(Buffer.from(body).toString('base64'));
}

console.log('base32 encode');
test('encode/decode round trip', () => {
  for (const hex of ['00', 'ff', '48656c6c6f21deadbeef', '0102030405060708090a0b0c0d0e0f10111213']) {
    const b = Buffer.from(hex, 'hex');
    assert.equal(Buffer.from(base32Decode(base32Encode(b))).toString('hex'), hex);
  }
});
test('known value', () => assert.equal(base32Encode(Buffer.from('12345678901234567890')), 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'));

console.log('Google Authenticator');
test('detects migration links', () => assert.ok(isGoogleMigration('  otpauth-migration://offline?data=x')));
test('parses several accounts', () => {
  const s1 = Buffer.from('12345678901234567890');
  const r = parseGoogleMigration(migrationUri([
    { secret: s1, name: 'GitHub:octo@example.com', issuer: 'GitHub' },
    { secret: Buffer.from('abcdefghij'), name: 'plain-name', issuer: '', algo: 2, digits: 2 },
  ]));
  assert.equal(r.entries.length, 2);
  assert.deepEqual(r.entries[0], { issuer: 'GitHub', account: 'octo@example.com', secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', algorithm: 'SHA1', digits: 6, period: 30 });
  assert.equal(r.entries[1].algorithm, 'SHA256');
  assert.equal(r.entries[1].digits, 8);
  assert.equal(r.entries[1].account, 'plain-name');
});
test('imports HOTP entries with counter 0', () => {
  const r = parseGoogleMigration(migrationUri([
    { secret: Buffer.from('abcdefghij'), name: 'a', issuer: 'A', type: 1 },
    { secret: Buffer.from('abcdefghij'), name: 'b', issuer: 'B' },
  ]));
  assert.equal(r.entries.length, 2);
  assert.equal(r.entries[0].type, 'hotp');
  assert.equal(r.entries[0].counter, 0);
  assert.equal(r.entries[1].period, 30);
  assert.equal(r.skipped, 0);
});
test('reports batch position for multi-QR exports', () => {
  const r = parseGoogleMigration(migrationUri([{ secret: Buffer.from('abcdefghij'), name: 'a', issuer: 'A' }], { size: 3, index: 1 }));
  assert.deepEqual(r.batch, { size: 3, index: 1 });
});
test('rejects damaged data', () => {
  assert.throws(() => parseGoogleMigration('otpauth-migration://offline'));
  assert.throws(() => parseGoogleMigration('otpauth-migration://offline?data=' + encodeURIComponent(Buffer.from([0x0a, 0x7f, 1]).toString('base64'))));
});

console.log('Aegis / 2FAS / links');
const aegis = { version: 1, header: { slots: null, params: null }, db: { version: 2, entries: [
  { type: 'totp', name: 'me', issuer: 'Reddit', favorite: true, info: { secret: 'JBSWY3DPEHPK3PXP', algo: 'SHA1', digits: 6, period: 30 } },
  { type: 'hotp', name: 'old', issuer: 'X', info: { secret: 'JBSWY3DP', algo: 'SHA1', digits: 6, counter: 0 } },
] } };
test('Aegis plain export', () => {
  const r = parseAegis(aegis);
  assert.equal(r.entries.length, 1);
  assert.equal(r.skipped, 1);
  assert.equal(r.entries[0].pinned, true);
});
test('Aegis encrypted export gives a clear message', () => {
  assert.throws(() => parseAegis({ header: { slots: [{}] }, db: 'xx' }), /encrypted/);
});
test('2FAS plain export', () => {
  const r = parse2FAS({ schemaVersion: 4, services: [{ name: 'Discord', secret: 'JBSWY3DPEHPK3PXP', otp: { account: 'me', issuer: 'Discord', digits: 6, period: 30, algorithm: 'SHA1', tokenType: 'TOTP' } }] });
  assert.deepEqual(r.entries[0], { issuer: 'Discord', account: 'me', secret: 'JBSWY3DPEHPK3PXP', algorithm: 'SHA1', digits: 6, period: 30 });
});
test('2FAS encrypted export gives a clear message', () => {
  assert.throws(() => parse2FAS({ servicesEncrypted: 'abc' }), /encrypted/);
});
test('otpauth link list parses TOTP and HOTP', () => {
  const r = parseLinks('otpauth://totp/A:a?secret=JBSWY3DP&issuer=A\n\nnonsense\notpauth://totp/B:b?secret=JBSWY3DP&issuer=B\notpauth://hotp/C?secret=JBSWY3DP\n');
  assert.equal(r.entries.length, 3);
  assert.equal(r.entries[0].type, 'totp');
  assert.equal(r.entries[1].type, 'totp');
  assert.equal(r.entries[2].type, 'hotp');
  assert.equal(r.skipped, 0);
});

console.log('file detection');
test('detects PopAuth backups (new and old name)', () => {
  assert.deepEqual(parseImportFile('{"app":"popauth-backup","v":1}'), { encrypted: true });
  assert.deepEqual(parseImportFile('{"app":"myauth-backup","v":1}'), { encrypted: true });
});
test('detects Aegis, 2FAS, links, Google', () => {
  assert.equal(parseImportFile(JSON.stringify(aegis)).source, 'Aegis');
  assert.equal(parseImportFile('{"services":[]}').source, '2FAS');
  assert.equal(parseImportFile('otpauth://totp/A:a?secret=JBSWY3DP').source, 'text list');
  assert.equal(parseImportFile(migrationUri([{ secret: Buffer.from('abcdefghij'), name: 'a', issuer: 'A' }])).source, 'Google Authenticator');
});
test('rejects unknown and empty files', () => {
  assert.throws(() => parseImportFile(''), /empty/);
  assert.throws(() => parseImportFile('{"hello":1}'), /Unknown file/);
  assert.throws(() => parseImportFile('{broken'), /valid JSON/);
  assert.throws(() => parseImportFile('just some words'), /No otpauth/);
});

console.log('normalizeEntry');
test('cleans good entries and rejects bad ones', () => {
  const n = normalizeEntry({ issuer: ' A ', account: 'b', secret: 'jbsw y3dp', algorithm: 'sha-256', digits: '8', period: '60' });
  assert.equal(n.secret, 'JBSWY3DP');
  assert.equal(n.algorithm, 'SHA256');
  assert.equal(n.digits, 8);
  assert.equal(n.period, 60);
  assert.deepEqual(n.tags, []);
  assert.equal(normalizeEntry({ secret: '!!!' }), null);
  assert.equal(normalizeEntry({ secret: 'JBSWY3DP', digits: 5 }), null);
  assert.equal(normalizeEntry({ secret: 'JBSWY3DP', algorithm: 'MD5' }), null);
  assert.equal(normalizeEntry(null), null);
});

console.log(`\n${passed} passed${process.exitCode ? ', some FAILED' : ''}`);
