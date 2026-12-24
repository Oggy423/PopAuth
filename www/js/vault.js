// Encrypted vault + encrypted backups.
// Key derivation: PBKDF2-SHA256 (600k iterations). Encryption: AES-256-GCM.
// The vault password never leaves memory; only the salt, iv and ciphertext are stored.

import { base32Encode } from './base32.js';

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();

export const KDF_ITERATIONS = 600000;
const FORMAT_VERSION = 1;
const FORMAT_VERSION_2 = 2;
const RECOVERY_CODE_BYTES = 20; // 160 bits -> 32 base32 chars -> 8 groups of 4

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

// ---------- Vault v2: entries encrypted with a random data key, wrapped twice --

export function formatRecoveryCode(code) {
  const clean = String(code).toUpperCase().replace(/[^A-Z2-7]/g, '');
  return clean.match(/.{1,4}/g).join('-');
}

export async function generateDataKey() {
  return subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
}

async function wrapKey(wrappingKey, keyToWrap, aad) {
  const raw = new Uint8Array(await subtle.exportKey('raw', keyToWrap));
  const sealed = await encryptWithKey(wrappingKey, toB64(raw), aad);
  return sealed;
}

async function unwrapKey(wrappingKey, wrapped, aad) {
  const raw = await decryptWithKey(wrappingKey, wrapped.iv, wrapped.data, aad);
  return subtle.importKey('raw', fromB64(raw), 'AES-GCM', true, ['encrypt', 'decrypt']);
}

// Returns { record, key, recoveryCode }. The recovery code is shown once and never stored.
export async function createVault2(password, entries = [], iterations = KDF_ITERATIONS) {
  const dataKey = await generateDataKey();
  const salt = random(16);
  const recSalt = random(16);
  const pwKey = await deriveKey(password, salt, iterations);
  const recoveryCode = formatRecoveryCode(base32Encode(random(RECOVERY_CODE_BYTES)));
  const recKey = await deriveKey(recoveryCode, recSalt, iterations);

  const pwWrap = await wrapKey(pwKey, dataKey, 'vault-v2-pw');
  const recWrap = await wrapKey(recKey, dataKey, 'vault-v2-rec');
  const sealed = await encryptWithKey(dataKey, JSON.stringify(entries), 'vault-v2-data');

  return {
    key: dataKey,
    recoveryCode,
    record: {
      v: FORMAT_VERSION_2,
      kdf: 'PBKDF2-SHA256',
      iter: iterations,
      salt: toB64(salt),
      recSalt: toB64(recSalt),
      pwIv: pwWrap.iv,
      pwData: pwWrap.data,
      recIv: recWrap.iv,
      recData: recWrap.data,
      ...sealed,
    },
  };
}

// Unlock a v1 or v2 vault with either the vault password or the recovery code.
// A v1 vault is unlocked with the password and flagged for upgrade (re-save as v2).
export async function unlockAny(secret, record) {
  if (!record || (record.v !== FORMAT_VERSION && record.v !== FORMAT_VERSION_2)) {
    throw new Error('Unknown vault format');
  }
  if (record.v === FORMAT_VERSION) {
    const { entries, key, salt, iter } = await unlockVault(secret, record);
    return { entries, key, salt, iter, version: 1 };
  }
  const iter = record.iter;
  let dataKey;
  try {
    const pwKey = await deriveKey(secret, fromB64(record.salt), iter);
    dataKey = await unwrapKey(pwKey, { iv: record.pwIv, data: record.pwData }, 'vault-v2-pw');
  } catch {
    const recKey = await deriveKey(secret, fromB64(record.recSalt), iter);
    dataKey = await unwrapKey(recKey, { iv: record.recIv, data: record.recData }, 'vault-v2-rec');
  }
  const json = await decryptWithKey(dataKey, record.iv, record.data, 'vault-v2-data');
  return {
    entries: JSON.parse(json),
    key: dataKey,
    salt: record.salt,
    recSalt: record.recSalt,
    iter,
    version: 2,
  };
}

// Re-encrypt entries with the same data key (fast, called on every save).
// Preserves the password/recovery wrappers from the existing record.
export async function saveVault2(key, saltB64, recSaltB64, iter, entries, record) {
  const sealed = await encryptWithKey(key, JSON.stringify(entries), 'vault-v2-data');
  return {
    v: FORMAT_VERSION_2,
    kdf: 'PBKDF2-SHA256',
    iter,
    salt: saltB64,
    recSalt: recSaltB64,
    pwIv: record.pwIv,
    pwData: record.pwData,
    recIv: record.recIv,
    recData: record.recData,
    ...sealed,
  };
}
