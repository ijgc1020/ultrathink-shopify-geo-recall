/** Constant-time Shopify HMAC-SHA256 OAuth & Webhook cryptographic verifiers (WebCrypto, zero deps). */

const SHOP_DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.myshopify\.com$/i;

export function isValidShopDomain(shop) {
  return SHOP_DOMAIN_RE.test(String(shop || '').trim());
}

function timingSafeEqualBytes(a, b) {
  if (a.length !== b.length) return false;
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

async function computeHmacSha256(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(message));
  return new Uint8Array(sig);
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
