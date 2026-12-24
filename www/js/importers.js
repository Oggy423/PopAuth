// Import from other authenticator apps. Everything here is pure parsing (no storage, no network).
import { base32Encode, base32Decode, normalizeSecret, isValidBase32 } from './base32.js';
import { parseOtpauth } from './totp.js';

const ALGOS = ['SHA1', 'SHA256', 'SHA512'];

// Turn anything parsed into a clean entry, or null if it is not a usable TOTP account.
export function normalizeEntry(x) {
  if (!x || !x.secret) return null;
  const secret = normalizeSecret(x.secret);
  if (!isValidBase32(secret)) return null;
  const algorithm = String(x.algorithm || 'SHA1').toUpperCase().replace('-', '');
  const digits = Number(x.digits || 6);
  const period = Number(x.period || 30);
  if (!ALGOS.includes(algorithm) || ![6, 7, 8].includes(digits) || !(period > 0 && period <= 300)) return null;
  return {
    issuer: String(x.issuer || '').trim(),
    account: String(x.account || '').trim(),
    secret,
    algorithm,
    digits,
    period,
    pinned: !!x.pinned,
    tags: Array.isArray(x.tags) ? x.tags.map((t) => String(t).trim()).filter(Boolean).slice(0, 10) : [],
    added: Number(x.added) || Date.now(),
    deleted: 0,
  };
}

// ---------------------------------------------------------------- Google Authenticator "Transfer accounts" QR
function readVarint(buf, pos) {
  let result = 0;
  let shift = 0;
  for (;;) {
    if (pos >= buf.length) throw new Error('Damaged export code');
    const b = buf[pos++];
    result += (b & 0x7f) * 2 ** shift;
    if (!(b & 0x80)) return [result, pos];
    shift += 7;
    if (shift > 63) throw new Error('Damaged export code');
  }
}

function* readFields(buf) {
  let pos = 0;
  while (pos < buf.length) {
    let key;
    [key, pos] = readVarint(buf, pos);
    const field = Math.floor(key / 8);
    const wire = key % 8;
    if (wire === 0) {
      let value;
      [value, pos] = readVarint(buf, pos);
      yield { field, value };
    } else if (wire === 2) {
      let len;
      [len, pos] = readVarint(buf, pos);
      if (pos + len > buf.length) throw new Error('Damaged export code');
      yield { field, bytes: buf.subarray(pos, pos + len) };
      pos += len;
    } else if (wire === 1) {
      pos += 8;
    } else if (wire === 5) {
      pos += 4;
    } else {
      throw new Error('Unsupported export code');
    }
  }
}

function b64ToBytes(str) {
  const s = atob(str.replace(/ /g, '+').replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, ''));
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

export function isGoogleMigration(text) {
  return String(text).trim().startsWith('otpauth-migration://');
}

export function parseGoogleMigration(uri) {
  let url;
  try {
    url = new URL(uri.trim());
  } catch {
    throw new Error('Not a valid export code');
  }
  const data = url.searchParams.get('data');
  if (!data) throw new Error('Export code has no data');
  let payload;
  try {
    payload = b64ToBytes(data);
  } catch {
    throw new Error('Damaged export code');
  }
  const dec = new TextDecoder();
  const entries = [];
  let skipped = 0;
  const batch = { size: 0, index: 0 };
  for (const f of readFields(payload)) {
    if (f.field === 3 && f.value !== undefined) batch.size = f.value;
    if (f.field === 4 && f.value !== undefined) batch.index = f.value;
    if (f.field !== 1 || !f.bytes) continue;
    const p = { algorithm: 0, digits: 0, type: 0 };
    for (const g of readFields(f.bytes)) {
      if (g.field === 1) p.secret = g.bytes;
      else if (g.field === 2) p.name = dec.decode(g.bytes);
      else if (g.field === 3) p.issuer = dec.decode(g.bytes);
      else if (g.field === 4) p.algorithm = g.value;
      else if (g.field === 5) p.digits = g.value;
      else if (g.field === 6) p.type = g.value;
    }
    const algo = { 0: 'SHA1', 1: 'SHA1', 2: 'SHA256', 3: 'SHA512' }[p.algorithm];
    if (!algo || !p.secret || !p.secret.length) {
      skipped++;
      continue;
    }
    let issuer = (p.issuer || '').trim();
    let account = (p.name || '').trim();
    const colon = account.indexOf(':');
    if (colon !== -1) {
      const head = account.slice(0, colon).trim();
      if (!issuer) issuer = head;
      if (!issuer || head === issuer) account = account.slice(colon + 1).trim();
    }
    if (p.type === 1) {
      entries.push({ issuer, account, secret: base32Encode(p.secret), algorithm: algo, digits: p.digits === 2 ? 8 : 6, type: 'hotp', counter: 0 });
    } else {
      entries.push({ issuer, account, secret: base32Encode(p.secret), algorithm: algo, digits: p.digits === 2 ? 8 : 6, period: 30 });
    }
  }
  if (!entries.length && !skipped) throw new Error('No accounts found in that export code');
  return { source: 'Google Authenticator', entries, skipped, batch };
}

// ---------------------------------------------------------------- Aegis (plain JSON export)
export function parseAegis(obj) {
  if (obj.header && obj.header.slots) {
    throw new Error('That Aegis backup is encrypted. In Aegis, export it again without a password.');
  }
  const list = obj?.db?.entries;
  if (!Array.isArray(list)) throw new Error('Not an Aegis export');
  const entries = [];
  let skipped = 0;
  for (const e of list) {
    if (e.type !== 'totp' || !e.info) {
      skipped++;
      continue;
    }
    entries.push({
      issuer: e.issuer || '',
      account: e.name || '',
      secret: e.info.secret,
      algorithm: e.info.algo,
      digits: e.info.digits,
      period: e.info.period,
      pinned: !!e.favorite,
    });
  }
  return { source: 'Aegis', entries, skipped };
}

// ---------------------------------------------------------------- 2FAS (plain JSON export)
export function parse2FAS(obj) {
  if (!Array.isArray(obj.services)) {
    if (obj.servicesEncrypted) throw new Error('That 2FAS backup is encrypted. In 2FAS, export it again without a password.');
    throw new Error('Not a 2FAS export');
  }
  const entries = [];
  let skipped = 0;
  for (const s of obj.services) {
    const o = s.otp || {};
    if (o.tokenType && String(o.tokenType).toUpperCase() !== 'TOTP') {
      skipped++;
      continue;
    }
    entries.push({
      issuer: o.issuer || s.name || '',
      account: o.account || '',
      secret: s.secret,
      algorithm: o.algorithm,
      digits: o.digits,
      period: o.period,
    });
  }
  return { source: '2FAS', entries, skipped };
}

// ---------------------------------------------------------------- plain list of otpauth:// links
export function parseLinks(text) {
  const entries = [];
  let skipped = 0;
  for (const raw of String(text).split(/\r?\n/)) {
    const line = raw.trim();
    if (!line.startsWith('otpauth://')) continue;
    try {
      entries.push(parseOtpauth(line));
    } catch {
      skipped++;
    }
  }
  if (!entries.length && !skipped) throw new Error('No otpauth:// links found in that file');
  return { source: 'text list', entries, skipped };
}

export function buildLinksText(entries, buildOtpauth) {
  return entries.map((e) => buildOtpauth(e)).join('\n') + '\n';
}

// Build an otpauth-migration:// URI for exporting accounts as a Google Authenticator QR.
// `entries` must be TOTP entries only (HOTP is not supported in migration URIs).
export function buildMigrationUri(entries, { size = 1, index = 0 } = {}) {
  const body = [];
  body.push(...intField(2, 1));
  body.push(...intField(3, size));
  body.push(...intField(4, index));
  body.push(...intField(5, 12345));
  for (const e of entries) {
    const p = [];
    const secret = base32Decode(e.secret);
    p.push(...lenField(1, secret));
    const name = new TextEncoder().encode(`${e.issuer}:${e.account}`);
    p.push(...lenField(2, name));
    p.push(...intField(4, 1)); // SHA1
    p.push(...intField(5, e.digits === 8 ? 2 : 1)); // 6 digits -> 1, 8 digits -> 2
    body.push(...lenField(1, p));
  }
  const data = Buffer.from(body).toString('base64');
  return 'otpauth-migration://offline?data=' + encodeURIComponent(data);
}

function intField(f, v) {
  const out = [];
  for (const b of varint(v)) out.push(b);
  return lenField(f, out);
}
function lenField(f, bytes) {
  return [...varint(f * 8 + 2), ...varint(bytes.length), ...bytes];
}
function varint(n) {
  const o = [];
  while (n > 127) { o.push((n & 127) | 128); n = Math.floor(n / 128); }
  o.push(n);
  return o;
}

// ---------------------------------------------------------------- figure out what a chosen file is
// Returns { encrypted: true } for a PopAuth backup (needs a password), otherwise { source, entries, skipped }.
export function parseImportFile(text) {
  const t = String(text).trim();
  if (!t) throw new Error('That file is empty');
  if (t.startsWith('{') || t.startsWith('[')) {
    let obj;
    try {
      obj = JSON.parse(t);
    } catch {
      throw new Error('That file is not valid JSON');
    }
    if (obj.app === 'popauth-backup' || obj.app === 'myauth-backup') return { encrypted: true };
    if (obj.db && obj.header) return parseAegis(obj);
    if (obj.services || obj.servicesEncrypted) return parse2FAS(obj);
    throw new Error('Unknown file. PopAuth can import its own backups, Aegis, 2FAS and otpauth:// lists.');
  }
  if (t.includes('otpauth-migration://')) {
    const line = t.split(/\s+/).find((w) => w.startsWith('otpauth-migration://'));
    return parseGoogleMigration(line);
  }
  return parseLinks(t);
}
