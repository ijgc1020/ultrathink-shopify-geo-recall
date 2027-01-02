/** Content-addressed SHA-256 L2 edge-cache envelopes with schema versioning & deterministic self-healing. */
import { readBoundedBytes } from './bounded_read.js';
import { sha256Hex } from './shopify_crypto.js';

export const L2_SCHEMA_VERSION = 'v1813';
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const FATAL_UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

async function sha256BytesHex(bytes) {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return [...new Uint8Array(digest)].map((x) => x.toString(16).padStart(2, '0')).join('');
}

export async function buildVerifiedL2Response(payload, maxAgeSec) {
  const bodyText = JSON.stringify(payload);
  const payloadSha256 = await sha256Hex(bodyText);
  return new Response(bodyText, {
    status: 200,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': `public, max-age=${maxAgeSec}`,
      'x-ut-schema-v': L2_SCHEMA_VERSION,
      'x-ut-payload-sha256': payloadSha256,
    },
  });
}

/**
 * Verify a cached L2 Response before trusting its JSON payload:
 * - HTTP 200 and no Content-Range
 * - x-ut-schema-v === 'v1813'
 * - x-ut-payload-sha256 === sha256Hex(rawText) via crypto.subtle.digest('SHA-256', ...)
 * - Bounded valid UTF-8, valid JSON, and caller schema validator passes
 */
export async function verifyL2Envelope(hit, maxBytes, validator) {
  if (!hit || hit.status !== 200 || hit.headers?.has?.('content-range')) {
    hit?.body?.cancel?.().catch?.(() => {});
    return {
      ok: false,
      reason: !hit ? 'missing' : hit.headers?.has?.('content-range') ? 'content_range' : `status_${hit.status}`,
    };
  }
  const schemaV = String(hit.headers?.get?.('x-ut-schema-v') || '').trim();
  if (schemaV !== L2_SCHEMA_VERSION) {
    hit.body?.cancel?.().catch?.(() => {});
    return { ok: false, reason: schemaV ? 'schema_drift' : 'missing_schema_header' };
  }
  const expectedSha = String(hit.headers?.get?.('x-ut-payload-sha256') || '').trim().toLowerCase();
  if (!SHA256_HEX_RE.test(expectedSha)) {
    hit.body?.cancel?.().catch?.(() => {});
    return { ok: false, reason: expectedSha ? 'invalid_sha_header' : 'missing_sha_header' };
  }
  let rawBytes;
  try {
    rawBytes = await readBoundedBytes(hit, maxBytes);
  } catch {
    return { ok: false, reason: 'body_read_error' };
  }
  if (rawBytes === null) return { ok: false, reason: 'oversized_payload' };
  let rawText;
  try {
    rawText = FATAL_UTF8.decode(rawBytes);
  } catch {
    return { ok: false, reason: 'invalid_utf8' };
  }
  const computedSha = await sha256BytesHex(rawBytes);
  if (computedSha !== expectedSha) {
    return { ok: false, reason: 'sha256_mismatch' };
  }
  let data;
  try {
    data = JSON.parse(rawText);
  } catch {
    return { ok: false, reason: 'malformed_json' };
  }
  if (typeof validator === 'function' && !validator(data)) {
    return { ok: false, reason: 'invalid_envelope_schema' };
  }
  return { ok: true, data };
}

export function deletePoisonedL2(cache, key, ctx) {
  if (!cache || typeof cache.delete !== 'function') return null;
  const del = Promise.resolve().then(() => cache.delete(key)).catch(() => {});
  if (typeof ctx?.waitUntil === 'function') ctx.waitUntil(del);
  return del;
}
