// TOTP (RFC 6238) / HOTP (RFC 4226) using the Web Crypto API
import { base32Decode, normalizeSecret } from './base32.js';

const subtle = globalThis.crypto.subtle;
const HASHES = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };

const keyCache = new Map();

async function getKey(secret, algorithm) {
  const id = algorithm + ':' + secret;
  if (keyCache.has(id)) return keyCache.get(id);
  const key = await subtle.importKey(
    'raw',
    base32Decode(secret),
    { name: 'HMAC', hash: HASHES[algorithm] },
    false,
    ['sign']
  );
  keyCache.set(id, key);
  return key;
}

export function clearKeyCache() {
  keyCache.clear();
}

export async function hotp(secret, counter, { digits = 6, algorithm = 'SHA1' } = {}) {
  if (!HASHES[algorithm]) throw new Error('Unsupported algorithm: ' + algorithm);
  const key = await getKey(normalizeSecret(secret), algorithm);
  const buf = new ArrayBuffer(8);
  const view = new DataView(buf);
  view.setUint32(0, Math.floor(counter / 0x100000000));
  view.setUint32(4, counter >>> 0);
  const mac = new Uint8Array(await subtle.sign('HMAC', key, buf));
  const offset = mac[mac.length - 1] & 0x0f;
  const bin =
    ((mac[offset] & 0x7f) << 24) |
    (mac[offset + 1] << 16) |
    (mac[offset + 2] << 8) |
    mac[offset + 3];
  return String(bin % 10 ** digits).padStart(digits, '0');
}

export async function totp(secret, { period = 30, digits = 6, algorithm = 'SHA1', time = Date.now() } = {}) {
  const counter = Math.floor(time / 1000 / period);
  return hotp(secret, counter, { digits, algorithm });
}

// Seconds left until the current code changes
export function secondsRemaining(period = 30, time = Date.now()) {
  return period - (Math.floor(time / 1000) % period);
}

// Parse an otpauth://totp or otpauth://hotp URI
export function parseOtpauth(uri) {
  let url;
  try {
    url = new URL(uri.trim());
  } catch {
    throw new Error('Not a valid otpauth link');
  }
  if (url.protocol !== 'otpauth:') throw new Error('Not an otpauth link');
  if (url.hostname !== 'totp' && url.hostname !== 'hotp') throw new Error('Only TOTP and HOTP codes are supported');

  const label = decodeURIComponent(url.pathname.replace(/^\//, ''));
  let issuer = url.searchParams.get('issuer') || '';
  let account = label;
  const colon = label.indexOf(':');
  if (colon !== -1) {
    const labelIssuer = label.slice(0, colon).trim();
    account = label.slice(colon + 1).trim();
    if (!issuer) issuer = labelIssuer;
  }

  const secret = normalizeSecret(url.searchParams.get('secret') || '');
  if (!secret) throw new Error('Link has no secret');
  base32Decode(secret); // validates

  const algorithm = (url.searchParams.get('algorithm') || 'SHA1').toUpperCase();
  if (!HASHES[algorithm]) throw new Error('Unsupported algorithm: ' + algorithm);
  const digits = parseInt(url.searchParams.get('digits') || '6', 10);
  if (![6, 7, 8].includes(digits)) throw new Error('Unsupported digit count');
  const counter = parseInt(url.searchParams.get('counter') || '0', 10);

  return {
    issuer,
    account,
    secret,
    algorithm,
    digits,
    period: url.hostname === 'totp' ? parseInt(url.searchParams.get('period') || '30', 10) : undefined,
    counter: url.hostname === 'hotp' ? counter : undefined,
    type: url.hostname,
  };
}

export function buildOtpauth(entry) {
  const label = entry.issuer
    ? `${encodeURIComponent(entry.issuer)}:${encodeURIComponent(entry.account)}`
    : encodeURIComponent(entry.account);
  const p = new URLSearchParams({ secret: entry.secret });
  if (entry.issuer) p.set('issuer', entry.issuer);
  if (entry.algorithm && entry.algorithm !== 'SHA1') p.set('algorithm', entry.algorithm);
  if (entry.digits && entry.digits !== 6) p.set('digits', String(entry.digits));
  if (entry.type === 'hotp') {
    p.set('counter', entry.counter || 0);
    return `otpauth://hotp/${label}?${p.toString()}`;
  }
  if (entry.period && entry.period !== 30) p.set('period', String(entry.period));
  return `otpauth://totp/${label}?${p.toString()}`;
}
