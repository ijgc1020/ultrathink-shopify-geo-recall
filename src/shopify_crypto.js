/** Constant-time Shopify HMAC-SHA256 OAuth, Webhook, App Bridge JWT, and AES-GCM cookie crypto (WebCrypto, zero deps). */

const SHOP_DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.myshopify\.com$/i;
const B64URL_RE = /^[A-Za-z0-9_-]+$/;
const CLOCK_SKEW_SEC = 10;
const IV_BYTES = 12;
const MAX_KEYS = 8;
const ENC = new TextEncoder();
const DEC = new TextDecoder();
const hmacKeyCache = new Map();
const aesKeyCache = new Map();

export function isValidShopDomain(shop) {
  return typeof shop === 'string' && SHOP_DOMAIN_RE.test(shop);
}

export async function timingSafeEqualBytes(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false;
  const [da, db] = await Promise.all([
    crypto.subtle.digest('SHA-256', a),
    crypto.subtle.digest('SHA-256', b),
  ]);
  const ba = new Uint8Array(da);
  const bb = new Uint8Array(db);
  if (typeof crypto.subtle?.timingSafeEqual === 'function') return crypto.subtle.timingSafeEqual(ba, bb);
  let diff = 0;
  for (let i = 0; i < ba.length; i++) diff |= ba[i] ^ bb[i];
  return diff === 0;
}

export async function timingSafeEqualStrings(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  return timingSafeEqualBytes(ENC.encode(a), ENC.encode(b));
}

function bytesToHex(bytes) {
  return [...bytes].map((x) => x.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex) {
  const s = String(hex || '').trim().toLowerCase();
  if (!/^[0-9a-f]+$/.test(s) || s.length % 2 !== 0) return null;
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function base64ToBytes(b64) {
  try {
    const bin = atob(String(b64 || '').trim());
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

function base64UrlToBytes(b64u) {
  if (typeof b64u !== 'string' || !B64URL_RE.test(b64u)) return null;
  const norm = b64u.replace(/-/g, '+').replace(/_/g, '/');
  return base64ToBytes(norm + (norm.length % 4 === 0 ? '' : '='.repeat(4 - (norm.length % 4))));
}

function bytesToBase64Url(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

async function getCachedKey(cache, secret, createFn) {
  const existing = cache.get(secret);
  if (existing) return existing;
  const key = await createFn(secret);
  if (cache.size >= MAX_KEYS) cache.delete(cache.keys().next().value);
  cache.set(secret, key);
  return key;
}

const getHmacKey = (secret) =>
  getCachedKey(hmacKeyCache, secret, (s) =>
    crypto.subtle.importKey('raw', ENC.encode(s), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']),
  );

const deriveAesKey = (secret) =>
  getCachedKey(aesKeyCache, secret, async (s) => {
    const digest = await crypto.subtle.digest('SHA-256', ENC.encode(`ut-shopify-aes:${s}`));
    return crypto.subtle.importKey('raw', digest, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  });

async function computeHmacSha256(secret, message) {
  const key = await getHmacKey(secret);
  const data = message instanceof Uint8Array ? message : ENC.encode(String(message ?? ''));
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, data));
}

export async function sha256Hex(input) {
  const data = input instanceof Uint8Array ? input : ENC.encode(String(input ?? ''));
  return bytesToHex(new Uint8Array(await crypto.subtle.digest('SHA-256', data)));
}

/** Verify Shopify Webhook `X-Shopify-Hmac-Sha256` (base64) in constant time. */
export async function verifyWebhookHmac(rawBody, hmacHeader, secret) {
  if (!secret || !hmacHeader) return false;
  const supplied = base64ToBytes(hmacHeader);
  return supplied ? await timingSafeEqualBytes(await computeHmacSha256(secret, rawBody), supplied) : false;
}

const escOAuthKey = (s) => String(s).replace(/%/g, '%25').replace(/&/g, '%26').replace(/=/g, '%3D');
const escOAuthVal = (s) => String(s).replace(/%/g, '%25').replace(/&/g, '%26');

/** Verify Shopify OAuth callback query parameters HMAC (hex) in constant time. */
export async function verifyOAuthHmac(searchParams, secret) {
  const hmacHex = searchParams.get('hmac') || '';
  if (!secret || !hmacHex) return false;
  const supplied = hexToBytes(hmacHex);
  if (!supplied) return false;
  const pairs = [];
  for (const [k, v] of searchParams.entries()) {
    if (k !== 'hmac' && k !== 'signature') pairs.push([k, v]);
  }
  pairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const message = pairs.map(([k, v]) => `${escOAuthKey(k)}=${escOAuthVal(v)}`).join('&');
  return await timingSafeEqualBytes(await computeHmacSha256(secret, message), supplied);
}

function parseCleanHttpsUrl(raw) {
  if (typeof raw !== 'string' || !raw.startsWith('https://')) return null;
  const authority = raw.slice('https://'.length).split(/[/?#]/)[0];
  if (!authority || /[@:]/.test(authority)) return null;
  try {
    const u = new URL(raw);
    return u.protocol === 'https:' && !u.port && !u.username && !u.password ? u : null;
  } catch {
    return null;
  }
}

function hasRepeatedJsonKeys(text) {
  const objects = [];
  const len = text.length;
  for (let i = 0; i < len; i++) {
    const code = text.charCodeAt(i);
    if (code === 123) objects.push(new Set()); // '{'
    else if (code === 125) objects.pop(); // '}'
    else if (code === 34) { // '"'
      const start = i;
      let hasEscape = false;
      while (i + 1 < len) {
        const ch = text.charCodeAt(++i);
        if (ch === 34) break;
        if (ch === 92) { hasEscape = true; i++; }
      }
      let next = i + 1;
      while (next < len) {
        const w = text.charCodeAt(next);
        if (w !== 32 && w !== 9 && w !== 10 && w !== 13) break;
        next++;
      }
      if (text.charCodeAt(next) !== 58) { i = next - 1; continue; } // ':'
      let key;
      try {
        key = hasEscape ? JSON.parse(text.slice(start, i + 1)) : text.slice(start + 1, i);
      } catch {
        return true;
      }
      const keys = objects[objects.length - 1];
      if (!keys || keys.has(key)) return true;
      keys.add(key);
      i = next;
    }
  }
  return false;
}

export async function verifySessionTokenJwtDetailed(jwt, apiKey, rawSecret, nowSec = Math.floor(Date.now() / 1000)) {
  const secret = typeof rawSecret === 'string' ? rawSecret.trim() : '';
  const cleanApiKey = typeof apiKey === 'string' ? apiKey.trim() : '';
  if (!secret) return { ok: false, reason: 'missing_secret' };
  if (typeof jwt !== 'string' || !jwt.trim() || !cleanApiKey) return { ok: false, reason: 'missing_token' };
  const parts = jwt.trim().split('.');
  if (parts.length !== 3 || !parts.every((p) => B64URL_RE.test(p))) return { ok: false, reason: 'malformed_jwt' };
  const [hdrB64, payB64, sigB64] = parts;
  const sigBytes = base64UrlToBytes(sigB64);
  if (!sigBytes) return { ok: false, reason: 'bad_sig_encoding' };
  if (!(await timingSafeEqualBytes(await computeHmacSha256(secret, `${hdrB64}.${payB64}`), sigBytes))) {
    return { ok: false, reason: 'invalid_signature' };
  }
  try {
    const hdrBytes = base64UrlToBytes(hdrB64);
    const payBytes = base64UrlToBytes(payB64);
    if (!hdrBytes || !payBytes) return { ok: false, reason: 'payload_parse_error' };
    const hdrText = DEC.decode(hdrBytes);
    const payText = DEC.decode(payBytes);
    const hdr = JSON.parse(hdrText);
    if (!hdr || typeof hdr !== 'object' || Array.isArray(hdr)) return { ok: false, reason: 'payload_parse_error' };
    if (hasRepeatedJsonKeys(hdrText)) return { ok: false, reason: 'duplicate_json_key' };
    if (hdr.alg !== 'HS256') return { ok: false, reason: 'unsupported_alg' };
    const payload = JSON.parse(payText);
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return { ok: false, reason: 'payload_parse_error' };
    if (hasRepeatedJsonKeys(payText)) return { ok: false, reason: 'duplicate_json_key' };
    if (payload.aud !== cleanApiKey) return { ok: false, reason: 'aud_mismatch' };
    if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp) || payload.exp <= nowSec - CLOCK_SKEW_SEC) {
      return { ok: false, reason: 'expired' };
    }
    if (payload.nbf !== undefined) {
      if (typeof payload.nbf !== 'number' || !Number.isFinite(payload.nbf)) return { ok: false, reason: 'invalid_nbf' };
      if (payload.nbf > nowSec + CLOCK_SKEW_SEC) return { ok: false, reason: 'not_yet_valid' };
    }
    const destUrl = parseCleanHttpsUrl(payload.dest);
    if (!destUrl || destUrl.pathname !== '/' || destUrl.search || destUrl.hash || !isValidShopDomain(destUrl.hostname)) {
      return { ok: false, reason: 'invalid_dest' };
    }
    const issUrl = parseCleanHttpsUrl(payload.iss);
    if (!issUrl || issUrl.hostname.toLowerCase() !== destUrl.hostname.toLowerCase()
        || issUrl.pathname !== '/admin' || issUrl.search || issUrl.hash) {
      return { ok: false, reason: 'invalid_iss' };
    }
    return { ok: true, shop: destUrl.hostname.toLowerCase(), sub: String(payload.sub || ''), iss: String(payload.iss), dest: destUrl.origin };
  } catch {
    return { ok: false, reason: 'payload_parse_error' };
  }
}

/** Verify Shopify App Bridge Session Token JWT (HS256 signed with SHOPIFY_API_SECRET). */
export async function verifySessionTokenJwt(jwt, apiKey, secret, nowSec = Math.floor(Date.now() / 1000)) {
  const res = await verifySessionTokenJwtDetailed(jwt, apiKey, secret, nowSec);
  return res.ok ? { shop: res.shop, sub: res.sub, iss: res.iss, dest: res.dest } : null;
}

/** Seal short-lived shop access token payload into an authenticated AES-GCM cookie value. */
export async function sealTokenCookie(payload, secret) {
  const key = await deriveAesKey(secret);
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, ENC.encode(JSON.stringify(payload))));
  return `v1.${bytesToBase64Url(iv)}.${bytesToBase64Url(cipher)}`;
}

/** Open and verify an AES-GCM sealed cookie value; returns null on tamper or expiry. */
export async function openTokenCookie(value, secret, nowSec = Math.floor(Date.now() / 1000)) {
  if (typeof value !== 'string' || typeof secret !== 'string' || !value || !secret) return null;
  const parts = value.trim().split('.');
  if (parts.length !== 3 || parts[0] !== 'v1') return null;
  const iv = base64UrlToBytes(parts[1]);
  const cipher = base64UrlToBytes(parts[2]);
  if (!iv || iv.length !== IV_BYTES || !cipher) return null;
  try {
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, await deriveAesKey(secret), cipher);
    const data = JSON.parse(DEC.decode(plain));
    return data?.shop && isValidShopDomain(data.shop) && typeof data.exp === 'number' && Number.isFinite(data.exp) && data.exp > nowSec ? data : null;
  } catch {
    return null;
  }
}

export function readCookie(cookieHeader, name) {
  for (const part of String(cookieHeader || '').split(';')) {
    const idx = part.indexOf('=');
    if (idx >= 0 && part.slice(0, idx).trim() === name) {
      try {
        return decodeURIComponent(part.slice(idx + 1).trim());
      } catch {
        return '';
      }
    }
  }
  return '';
}

export function randomHex(byteLen = 16) {
  return bytesToHex(crypto.getRandomValues(new Uint8Array(byteLen)));
}
