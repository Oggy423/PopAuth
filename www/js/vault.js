// Encrypted vault + encrypted backups.
// Key derivation: PBKDF2-SHA256 (600k iterations). Encryption: AES-256-GCM.
// The vault password never leaves memory; only the salt, iv and ciphertext are stored.

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();

export const KDF_ITERATIONS = 600000;
const FORMAT_VERSION = 1;

function toB64(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

function fromB64(str) {
  const s = atob(str);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

function random(n) {
  return globalThis.crypto.getRandomValues(new Uint8Array(n));
}

async function deriveKey(password, salt, iterations) {
  const base = await subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    base,
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );
}

async function encryptWithKey(key, plaintext, aad) {
  const iv = random(12);
  const ct = await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: enc.encode(aad) },
    key,
    enc.encode(plaintext)
  );
  return { iv: toB64(iv), data: toB64(new Uint8Array(ct)) };
}

async function decryptWithKey(key, ivB64, dataB64, aad) {
  try {
    const pt = await subtle.decrypt(
      { name: 'AES-GCM', iv: fromB64(ivB64), additionalData: enc.encode(aad) },
      key,
      fromB64(dataB64)
    );
    return dec.decode(pt);
  } catch {
    throw new Error('Wrong password or the data is damaged');
  }
}

// ---------- Local vault ----------

// Returns { record, key }. `record` is what gets stored on disk.
export async function createVault(password, entries = [], iterations = KDF_ITERATIONS) {
  const salt = random(16);
  const key = await deriveKey(password, salt, iterations);
  const sealed = await encryptWithKey(key, JSON.stringify(entries), 'vault-v1');
  return {
    key,
    record: { v: FORMAT_VERSION, kdf: 'PBKDF2-SHA256', iter: iterations, salt: toB64(salt), ...sealed },
  };
}

// Unlock a stored record. Returns { entries, key, salt, iter }.
export async function unlockVault(password, record) {
  if (!record || record.v !== FORMAT_VERSION) throw new Error('Unknown vault format');
  const salt = fromB64(record.salt);
  const key = await deriveKey(password, salt, record.iter);
  const json = await decryptWithKey(key, record.iv, record.data, 'vault-v1');
  return { entries: JSON.parse(json), key, salt: record.salt, iter: record.iter };
}

// Re-encrypt with an already-derived key (fast; used on every save)
export async function saveVault(key, saltB64, iter, entries) {
  const sealed = await encryptWithKey(key, JSON.stringify(entries), 'vault-v1');
  return { v: FORMAT_VERSION, kdf: 'PBKDF2-SHA256', iter, salt: saltB64, ...sealed };
}

// ---------- Encrypted backups ----------

export async function exportBackup(entries, password, iterations = KDF_ITERATIONS) {
  const salt = random(16);
  const key = await deriveKey(password, salt, iterations);
  const payload = JSON.stringify({ app: 'popauth', exportedAt: new Date().toISOString(), entries });
  const sealed = await encryptWithKey(key, payload, 'backup-v1');
  return JSON.stringify({
    app: 'popauth-backup',
    v: FORMAT_VERSION,
    kdf: 'PBKDF2-SHA256',
    iter: iterations,
    salt: toB64(salt),
    ...sealed,
  });
}

export async function importBackup(fileText, password) {
  let file;
  try {
    file = JSON.parse(fileText);
  } catch {
    throw new Error('This is not a PopAuth backup');
  }
  if ((file.app !== 'popauth-backup' && file.app !== 'myauth-backup') || file.v !== FORMAT_VERSION) throw new Error('This is not a PopAuth backup');
  const key = await deriveKey(password, fromB64(file.salt), file.iter);
  const json = await decryptWithKey(key, file.iv, file.data, 'backup-v1');
  const parsed = JSON.parse(json);
  if (!Array.isArray(parsed.entries)) throw new Error('Backup has no accounts');
  return parsed.entries;
}

// Merge imported entries, skipping ones already present (same issuer+account+secret)
export function mergeEntries(existing, incoming) {
  const seen = new Set(existing.map((e) => `${e.issuer}|${e.account}|${e.secret}`));
  const added = [];
  for (const e of incoming) {
    const id = `${e.issuer}|${e.account}|${e.secret}`;
    if (!seen.has(id)) {
      seen.add(id);
      added.push(e);
    }
  }
  return { merged: [...existing, ...added], addedCount: added.length, skipped: incoming.length - added.length };
}

export function newId() {
  return toB64(random(9)).replace(/[+/=]/g, 'x');
}

// =====================================================================================
// Vault format 2: a random data key encrypts the accounts. That data key is stored twice,
// locked once by the password and once by the recovery code. Either one opens the vault,
// and changing the password never needs the accounts to be re-encrypted.
// =====================================================================================
import { base32Encode, base32Decode } from './base32.js';

const V2 = 2;
const RECOVERY_BYTES = 20; // 160 bits

async function newDataKey() {
  return subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
}

async function wrapDataKey(dataKey, wrapKey, aad) {
  const raw = new Uint8Array(await subtle.exportKey('raw', dataKey));
  return encryptWithKeyBytes(wrapKey, raw, aad);
}

async function encryptWithKeyBytes(key, bytes, aad) {
  const iv = random(12);
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(aad) }, key, bytes);
  return { iv: toB64(iv), data: toB64(new Uint8Array(ct)) };
}

async function unwrapDataKey(wrapped, wrapKey, aad) {
  let raw;
  try {
    raw = await subtle.decrypt({ name: 'AES-GCM', iv: fromB64(wrapped.iv), additionalData: enc.encode(aad) }, wrapKey, fromB64(wrapped.data));
  } catch {
    return null;
  }
  return subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
}

async function recoveryKeyFromBytes(bytes) {
  const base = await subtle.importKey('raw', bytes, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: enc.encode('popauth-recovery-v1') },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export function formatRecoveryCode(bytes) {
  return base32Encode(bytes).match(/.{1,4}/g).join('-');
}

// Accepts any spacing, dashes and lower case. Throws when the code cannot be right.
export function parseRecoveryCode(text) {
  const clean = String(text).toUpperCase().replace(/[^A-Z2-7]/g, '');
  if (clean.length !== 32) throw new Error('A recovery code has 32 letters and digits');
  const bytes = base32Decode(clean);
  if (bytes.length !== RECOVERY_BYTES) throw new Error('A recovery code has 32 letters and digits');
  return bytes;
}

async function buildMeta(dataKey, password, recoveryBytes, iterations) {
  const salt = random(16);
  const pwKey = await deriveKey(password, salt, iterations);
  return {
    v: V2,
    kdf: 'PBKDF2-SHA256',
    iter: iterations,
    salt: toB64(salt),
    wrapPw: await wrapDataKey(dataKey, pwKey, 'wrap-pw-v2'),
    wrapRec: await wrapDataKey(dataKey, await recoveryKeyFromBytes(recoveryBytes), 'wrap-rec-v2'),
  };
}

async function sealRecord(meta, dataKey, entries) {
  const sealed = await encryptWithKey(dataKey, JSON.stringify(entries), 'vault-v2');
  return { ...meta, ...sealed };
}

const metaOf = (r) => ({ v: r.v, kdf: r.kdf, iter: r.iter, salt: r.salt, wrapPw: r.wrapPw, wrapRec: r.wrapRec });

export const isV2 = (record) => !!record && record.v === V2;

// New vault. Returns { record, session, recoveryCode }. Show recoveryCode to the user once.
export async function createVaultV2(password, entries = [], iterations = KDF_ITERATIONS) {
  const dataKey = await newDataKey();
  const recoveryBytes = random(RECOVERY_BYTES);
  const meta = await buildMeta(dataKey, password, recoveryBytes, iterations);
  return { record: await sealRecord(meta, dataKey, entries), session: { dataKey, meta }, recoveryCode: formatRecoveryCode(recoveryBytes) };
}

async function openWith(dataKey, record) {
  const json = await decryptWithKey(dataKey, record.iv, record.data, 'vault-v2');
  return { entries: JSON.parse(json), session: { dataKey, meta: metaOf(record) } };
}

export async function unlockVaultV2(password, record) {
  if (!isV2(record)) throw new Error('Unknown vault format');
  const pwKey = await deriveKey(password, fromB64(record.salt), record.iter);
  const dataKey = await unwrapDataKey(record.wrapPw, pwKey, 'wrap-pw-v2');
  if (!dataKey) throw new Error('Wrong password or the data is damaged');
  return openWith(dataKey, record);
}

export async function unlockWithRecovery(code, record) {
  if (!isV2(record)) throw new Error('This vault has no recovery code yet');
  const dataKey = await unwrapDataKey(record.wrapRec, await recoveryKeyFromBytes(parseRecoveryCode(code)), 'wrap-rec-v2');
  if (!dataKey) throw new Error('That recovery code is not right');
  return openWith(dataKey, record);
}

// Unlocks either format. An old (v1) vault is upgraded: the result then has `upgraded` with the new record
// and a fresh recovery code, which the caller must show to the user and then store.
export async function unlockAny(password, record) {
  if (isV2(record)) return unlockVaultV2(password, record);
  const old = await unlockVault(password, record); // throws on a wrong password
  const made = await createVaultV2(password, old.entries);
  return { entries: old.entries, session: made.session, upgraded: { record: made.record, recoveryCode: made.recoveryCode } };
}

export async function saveVaultV2(session, entries) {
  return sealRecord(session.meta, session.dataKey, entries);
}

// New password, same data key: used after a forgotten password (via recovery code) and for "change password".
export async function setPasswordV2(session, newPassword, entries, iterations = KDF_ITERATIONS) {
  const salt = random(16);
  const key = await deriveKey(newPassword, salt, iterations);
  const meta = { ...session.meta, iter: iterations, salt: toB64(salt), wrapPw: await wrapDataKey(session.dataKey, key, 'wrap-pw-v2') };
  const next = { dataKey: session.dataKey, meta };
  return { session: next, record: await sealRecord(meta, session.dataKey, entries) };
}

// Replaces the recovery code (the old one stops working). Returns the new code to show once.
export async function newRecoveryV2(session, entries) {
  const bytes = random(RECOVERY_BYTES);
  const wrapRec = await wrapDataKey(session.dataKey, await recoveryKeyFromBytes(bytes), 'wrap-rec-v2');
  const meta = { ...session.meta, wrapRec };
  return { session: { dataKey: session.dataKey, meta }, record: await sealRecord(meta, session.dataKey, entries), recoveryCode: formatRecoveryCode(bytes) };
}


// Opens a v2 record that was written with the SAME data key (e.g. the newer copy from the server).
// The wrapped keys inside the record are taken over, so a password changed elsewhere keeps working.
export async function reopenV2(session, record) {
  if (!isV2(record)) throw new Error('Unknown vault format');
  return openWith(session.dataKey, record);
}
