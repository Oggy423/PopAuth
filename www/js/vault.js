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
