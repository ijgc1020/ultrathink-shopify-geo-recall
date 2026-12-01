/** Constant-time Shopify HMAC-SHA256 OAuth, Webhook, App Bridge JWT, and AES-GCM cookie crypto (WebCrypto, zero deps). */

const SHOP_DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.myshopify\.com$/i;
const CLOCK_SKEW_SEC = 5;
const IV_BYTES = 12;

export function isValidShopDomain(shop) {
  return SHOP_DOMAIN_RE.test(String(shop || '').trim());
}

function timingSafeEqualBytes(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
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
  const norm = String(b64u || '').replace(/-/g, '+').replace(/_/g, '/');
  const pad = norm.length % 4 === 0 ? '' : '='.repeat(4 - (norm.length % 4));
  return base64ToBytes(norm + pad);
}

function bytesToBase64Url(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

async function computeHmacSha256(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(message));
  return new Uint8Array(sig);
}

async function deriveAesKey(secret) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`ut-shopify-aes:${secret}`));
  return crypto.subtle.importKey('raw', digest, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

/** Verify Shopify Webhook `X-Shopify-Hmac-Sha256` (base64) in constant time. */
export async function verifyWebhookHmac(rawBody, hmacHeader, secret) {
  if (!secret || !hmacHeader) return false;
  const supplied = base64ToBytes(hmacHeader);
  if (!supplied) return false;
  const expected = await computeHmacSha256(secret, rawBody);
  return timingSafeEqualBytes(expected, supplied);
}

/** Verify Shopify OAuth callback query parameters HMAC (hex) in constant time. */
export async function verifyOAuthHmac(searchParams, secret) {
  const hmacHex = searchParams.get('hmac') || '';
  if (!secret || !hmacHex) return false;
  const supplied = hexToBytes(hmacHex);
  if (!supplied) return false;
  const pairs = [];
  for (const [k, v] of searchParams.entries()) {
    if (k === 'hmac' || k === 'signature') continue;
    pairs.push([k, v]);
  }
  pairs.sort((a, b) => a[0].localeCompare(b[0]));
  const message = pairs.map(([k, v]) => `${k}=${v}`).join('&');
  const expected = await computeHmacSha256(secret, message);
  return timingSafeEqualBytes(expected, supplied);
}

export async function verifySessionTokenJwtDetailed(jwt, apiKey, rawSecret, nowSec = Math.floor(Date.now() / 1000)) {
  const secret = String(rawSecret || '').trim();
  if (!secret) return { ok: false, reason: 'missing_secret' };
  if (!jwt || !apiKey) return { ok: false, reason: 'missing_token' };
  const parts = String(jwt).trim().split('.');
  if (parts.length !== 3) return { ok: false, reason: 'malformed_jwt' };
  const [hdrB64, payB64, sigB64] = parts;
  const sigBytes = base64UrlToBytes(sigB64);
  if (!sigBytes) return { ok: false, reason: 'bad_sig_encoding' };
  const expected = await computeHmacSha256(secret, `${hdrB64}.${payB64}`);
  if (!timingSafeEqualBytes(expected, sigBytes)) return { ok: false, reason: 'invalid_signature' };
  try {
    const hdr = JSON.parse(new TextDecoder().decode(base64UrlToBytes(hdrB64)));
    if (hdr?.alg !== 'HS256') return { ok: false, reason: 'unsupported_alg' };
    const payload = JSON.parse(new TextDecoder().decode(base64UrlToBytes(payB64)));
    if (payload?.aud !== apiKey) return { ok: false, reason: 'aud_mismatch' };
    if (typeof payload.exp !== 'number' || payload.exp <= nowSec - CLOCK_SKEW_SEC) return { ok: false, reason: 'expired' };
    if (typeof payload.nbf === 'number' && payload.nbf > nowSec + CLOCK_SKEW_SEC) return { ok: false, reason: 'not_yet_valid' };
    const destUrl = new URL(String(payload.dest || ''));
    if (destUrl.protocol !== 'https:' || !isValidShopDomain(destUrl.hostname)) return { ok: false, reason: 'invalid_dest' };
    return { ok: true, shop: destUrl.hostname.toLowerCase(), sub: String(payload.sub || ''), iss: String(payload.iss || ''), dest: destUrl.origin };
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
  const plain = new TextEncoder().encode(JSON.stringify(payload));
  const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plain));
  return `v1.${bytesToBase64Url(iv)}.${bytesToBase64Url(cipher)}`;
}

/** Open and verify an AES-GCM sealed cookie value; returns null on tamper or expiry. */
export async function openTokenCookie(value, secret, nowSec = Math.floor(Date.now() / 1000)) {
  if (!value || !secret) return null;
  const parts = String(value).trim().split('.');
  if (parts.length !== 3 || parts[0] !== 'v1') return null;
  const iv = base64UrlToBytes(parts[1]);
  const cipher = base64UrlToBytes(parts[2]);
  if (!iv || iv.length !== IV_BYTES || !cipher) return null;
  try {
    const key = await deriveAesKey(secret);
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipher);
    const data = JSON.parse(new TextDecoder().decode(plain));
    if (!data?.shop || !isValidShopDomain(data.shop) || typeof data.exp !== 'number' || data.exp <= nowSec) return null;
    return data;
  } catch {
    return null;
  }
}

export function readCookie(cookieHeader, name) {
  for (const part of String(cookieHeader || '').split(';')) {
    const idx = part.indexOf('=');
    if (idx < 0) continue;
    if (part.slice(0, idx).trim() === name) return decodeURIComponent(part.slice(idx + 1).trim());
  }
  return '';
}

export function randomHex(byteLen = 16) {
  const b = crypto.getRandomValues(new Uint8Array(byteLen));
  return [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
}
