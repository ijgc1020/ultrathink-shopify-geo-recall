import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import test from 'node:test';
import pkg from './package.json' with { type: 'json' };
import worker, { parseByteRange } from './src/index.js';
import { parseRetryAfterMs, parseStrictContentLength, readBoundedBytes } from './src/bounded_read.js';
import { createRecallMatcher } from './src/recall_matcher.js';
import { buildScanReport, fetchActiveAppSubscriptions, sanitizeStoreDomain, scanShopifyStore } from './src/recall_geo.js';
import { sealTokenCookie, verifySessionTokenJwtDetailed } from './src/shopify_crypto.js';

function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Fully independent O(P * R) brute-force reference oracle (zero calls to matcher.* helpers). */
function bruteForceMatch(products, recalls) {
  const ignored = new Set(['sans marque', 'none', 'unknown', 'generic', 'no brand', 'non renseigne']);
  const foldText = (raw) => {
    const decomposed = String(raw ?? '').normalize('NFKD');
    let stripped = '';
    for (const ch of decomposed) {
      if (!/\p{M}/u.test(ch)) stripped += ch;
    }
    return stripped.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
  };
  const cleanBrand = (raw) => {
    const b = foldText(raw);
    return b.length >= 4 && !ignored.has(b) ? b : '';
  };
  const cleanNumericCode = (raw) => {
    const s = String(raw ?? '').trim();
    if (!s || s[0] < '0' || s[0] > '9') return '';
    let digits = '';
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      if (c >= '0' && c <= '9') digits += c;
      else if (c !== ' ' && c !== '-') return '';
    }
    if (digits.length !== 8 && digits.length !== 12 && digits.length !== 13 && digits.length !== 14) return '';
    for (let i = 0; i < digits.length; i++) {
      if (digits[i] !== '0') return digits;
    }
    return '';
  };
  const extractRecordCodes = (record) => {
    const rawList = Array.isArray(record.gtins) && record.gtins.length ? record.gtins : [record.gtin];
    const seen = new Set();
    const result = [];
    for (const item of rawList) {
      const code = cleanNumericCode(item);
      if (code && !seen.has(code)) {
        seen.add(code);
        result.push(code);
      }
    }
    return result;
  };
  const pad14 = (code) => '0'.repeat(14 - code.length) + code;
  const hasWholePhrase = (haystack, phrase) => {
    if (!haystack || !phrase) return false;
    const hTokens = haystack.split(' ');
    const pTokens = phrase.split(' ');
    outer: for (let i = 0; i <= hTokens.length - pTokens.length; i++) {
      for (let j = 0; j < pTokens.length; j++) {
        if (hTokens[i + j] !== pTokens[j]) continue outer;
      }
      return true;
    }
    return false;
  };

  const rank = { barcode: 0, sku: 1, brand: 2 };
  const out = [];
  for (let p = 0; p < products.length; p++) {
    const product = products[p];
    const variants = product.variants || [];
    const normTitle = foldText(product.title);
    const vendor = foldText(product.vendor);
    for (let r = 0; r < recalls.length; r++) {
      const record = recalls[r];
      const codes = extractRecordCodes(record);
      const brand = cleanBrand(record.brand);
      let best = null;
      for (let c = 0; c < codes.length; c++) {
        const code = codes[c];
        const g14 = pad14(code);
        for (let v = 0; v < variants.length; v++) {
          const b = cleanNumericCode(variants[v].barcode);
          if (b && pad14(b) === g14) {
            if (!best || best.kind !== 'barcode' || c < best.c) best = { kind: 'barcode', reason: `GTIN Match (${code})`, c };
          }
          const s = cleanNumericCode(variants[v].sku);
          if (s && s === code) {
            if (!best || best.kind === 'brand' || (best.kind === 'sku' && c < best.c)) best = { kind: 'sku', reason: `Numeric SKU overlap (${code})`, c };
          }
        }
      }
      if (!best && brand && (vendor === brand || hasWholePhrase(normTitle, brand))) {
        best = { kind: 'brand', reason: `Brand overlap (${record.brand})`, c: Infinity };
      }
      if (best) {
        out.push({
          product_index: p,
          product_id: String(product.id || ''),
          product_title: product.title || '',
          match_kind: best.kind,
          match_reason: best.reason,
          recall_source: record.source,
          recall_reference: record.reference,
          recall_product: record.product,
          official_url: record.official_url,
          published: record.published || '',
        });
      }
    }
  }
  return out.sort((a, b) => rank[a.match_kind] - rank[b.match_kind]);
}

test('Differential Oracle Fuzz: createRecallMatcher matches independent O(P*R) oracle across 1,000 seeded catalogs', () => {
  const matcher = createRecallMatcher();
  const rng = mulberry32(0x186001);
  const brands = ['Acme', 'Café Éclair', 'Nordic Home', 'Lumen Pro', 'Sans Marque', 'Generic', 'None', 'AB', 'Zürich Tech', 'Bambino Care'];
  const gtins = ['0012345678905', '12345678905', '00012345678905', '4006 3813-33931', '4006381333931', '12345678', '00000000', 'bad-code', '9780140449136', ''];
  let barcodeHits = 0;
  let skuHits = 0;
  let brandHits = 0;
  for (let iter = 0; iter < 1000; iter++) {
    const pCount = 1 + Math.floor(rng() * 5);
    const rCount = 1 + Math.floor(rng() * 6);
    const products = Array.from({ length: pCount }, (_, i) => ({
      id: i + 1,
      title: `${brands[Math.floor(rng() * brands.length)]} Widget ${i}`,
      vendor: brands[Math.floor(rng() * brands.length)],
      variants: Array.from({ length: 1 + Math.floor(rng() * 3) }, () => ({
        barcode: gtins[Math.floor(rng() * gtins.length)],
        sku: gtins[Math.floor(rng() * gtins.length)],
      })),
    }));
    const recalls = Array.from({ length: rCount }, (_, r) => ({
      source: r % 2 === 0 ? 'FR_RAPPELCONSO' : 'US_CPSC',
      reference: `REF-${iter}-${r}`,
      brand: brands[Math.floor(rng() * brands.length)],
      product: `Recalled item ${r}`,
      gtins: [gtins[Math.floor(rng() * gtins.length)], gtins[Math.floor(rng() * gtins.length)]].filter(Boolean),
      official_url: `https://example.org/recall/${r}`,
      published: '2026-12-20',
    }));
    const actual = matcher.matchCatalogRecalls(products, recalls);
    const expected = bruteForceMatch(products, recalls);
    assert.deepEqual(actual, expected, `Differential mismatch at iteration ${iter}`);
    for (const hit of actual) {
      if (hit.match_kind === 'barcode') barcodeHits++;
      else if (hit.match_kind === 'sku') skuHits++;
      else if (hit.match_kind === 'brand') brandHits++;
    }
  }
  assert.ok(
    barcodeHits > 50 && skuHits > 50 && brandHits > 50,
    `Expected non-trivial oracle coverage (>50 each), got barcode=${barcodeHits}, sku=${skuHits}, brand=${brandHits}`,
  );
});

test('Fuzz: parseByteRange (structured + adversarial) & sanitizeStoreDomain satisfy non-trivial coverage floors', () => {
  const rng = mulberry32(0x186002);
  const chars = 'bytes=0123456789- ,/abcXYZ\r\n';
  let validHits = 0;
  let multiHits = 0;
  let invalidHits = 0;

  for (let i = 0; i < 500; i++) {
    const mode = i % 10;
    const total = 1 + Math.floor(rng() * 100_000);
    if (mode === 0 || mode === 1) {
      // Structured bytes=start-end (including end >= total clamping)
      const start = Math.floor(rng() * total);
      const rawEnd = start + Math.floor(rng() * (total + 500));
      const parsed = parseByteRange(`bytes=${start}-${rawEnd}`, total);
      assert.deepEqual(parsed, { start, end: Math.min(rawEnd, total - 1) });
      validHits++;
    } else if (mode === 2) {
      // Structured suffix bytes=-N (including N > total clamping)
      const suffix = 1 + Math.floor(rng() * (total + 250));
      const parsed = parseByteRange(`bytes=-${suffix}`, total);
      assert.deepEqual(parsed, { start: Math.max(0, total - suffix), end: total - 1 });
      validHits++;
    } else if (mode === 3) {
      // Structured open-ended bytes=start-
      const start = Math.floor(rng() * total);
      const parsed = parseByteRange(`BYTES=${start}-`, total);
      assert.deepEqual(parsed, { start, end: total - 1 });
      validHits++;
    } else if (mode === 4 || mode === 5) {
      // Structured multi-range
      const a = Math.floor(rng() * 50);
      const b = a + 1 + Math.floor(rng() * 50);
      const parsed = parseByteRange(`bytes=${a}-${b}, ${b + 2}-${b + 10}`, total);
      assert.equal(parsed, 'multi');
      multiHits++;
    } else if (mode === 6) {
      // Structured invalid: reversed, out-of-bounds, zero suffix, empty dash, zero total
      const badTemplates = [
        `bytes=${total}-${total + 10}`,
        `bytes=${Math.min(total - 1, 50) + 10}-${Math.min(total - 1, 50)}`,
        'bytes=-0',
        'bytes=-',
        'bytes=',
        'items=0-10',
        'bytes=abc-def',
        'bytes=1-2-3',
      ];
      const hdr = badTemplates[Math.floor(rng() * badTemplates.length)];
      assert.equal(parseByteRange(hdr, mode === 6 && i % 20 === 6 ? 0 : total), 'invalid', hdr);
      invalidHits++;
    } else {
      // Unstructured adversarial noise
      let hdr = '';
      const len = Math.floor(rng() * 36);
      for (let j = 0; j < len; j++) hdr += chars[Math.floor(rng() * chars.length)];
      const parsed = parseByteRange(hdr, total);
      if (parsed === 'invalid') invalidHits++;
      else if (parsed === 'multi') multiHits++;
      else {
        assert.ok(parsed.start >= 0 && parsed.end < total && parsed.start <= parsed.end);
        validHits++;
      }
    }
  }
  assert.ok(
    validHits >= 100 && multiHits >= 50 && invalidHits >= 100,
    `Expected parseByteRange fuzz floors (valid>=100, multi>=50, invalid>=100), got valid=${validHits}, multi=${multiHits}, invalid=${invalidHits}`,
  );
  for (const badHost of [
    'metadata.google.internal',
    'metadata.goog',
    '127.0.0.1.nip.io',
    '10.0.0.1.sslip.io',
    'shop.xip.io',
    'test.localtest.me',
    'localtest.me',
    'app.lvh.me',
    'lvh.me',
    'store.vcap.me',
    'vcap.me',
    'eurocompliancestudio.com',
    'evil.local',
    '169.254.169.254',
    'evil.com\r\nX-Injected: 1',
  ]) {
    assert.throws(() => sanitizeStoreDomain(badHost), /Invalid public Shopify store domain/, badHost);
  }
});

test('v1.8.6 regressions: OPTIONS preflight, multi-range avoids RAM buffering, revoked pagination returns 401', async (t) => {
  const opt = await worker.fetch(new Request('https://app.eurocompliancestudio.com/api/scan', {
    method: 'OPTIONS',
    headers: { origin: 'https://admin.shopify.com' },
  }), {}, {});
  assert.equal(opt.status, 204);
  assert.equal(opt.headers.get('access-control-allow-origin'), 'https://admin.shopify.com');
  assert.match(opt.headers.get('access-control-allow-methods') || '', /POST/);

  // Multi-range on warm edge cache cancels cached stream without calling arrayBuffer() and falls through to upstream
  const origCaches = globalThis.caches;
  let upstreamFetched = 0;
  t.mock.method(globalThis, 'fetch', async (url) => {
    const u = String(url);
    if (u.includes('raw.githubusercontent.com')) {
      upstreamFetched++;
      return new Response('--b\r\nContent-Range: bytes 0-3/16\r\n\r\n0123\r\n--b--', {
        status: 206,
        headers: { 'content-type': 'multipart/byteranges; boundary=b' },
      });
    }
    if (u.includes('/admin/api/') && u.includes('/graphql.json')) {
      return new Response('Unauthorized', { status: 401 });
    }
    return new Response('not found', { status: 404 });
  });
  let arrayBufCalled = false;
  globalThis.caches = {
    default: {
      async match() {
        const r = new Response('0123456789abcdef', { status: 200, headers: { 'content-type': 'video/mp4', etag: '"v1"' } });
        r.arrayBuffer = async () => { arrayBufCalled = true; throw new Error('Should not buffer multi-range into RAM'); };
        return r;
      },
      async put() {},
    },
  };
  try {
    const multiRes = await worker.fetch(new Request('https://app.eurocompliancestudio.com/demo.mp4', {
      headers: { range: 'bytes=0-3, 6-9' },
    }), {}, {});
    assert.equal(multiRes.status, 206);
    assert.equal(multiRes.headers.get('content-type'), 'multipart/byteranges; boundary=b');
    assert.equal(arrayBufCalled, false, 'Multi-range must NOT buffer full video into Worker RAM');
    assert.equal(upstreamFetched, 1, 'Multi-range hit falls through cleanly to upstream');
    assert.match(await multiRes.text(), /Content-Range: bytes 0-3\/16/);
  } finally {
    globalThis.caches = origCaches;
  }

  // Revoked OAuth cookie during Pro pagination returns 401 (not 503) and clears session cookie
  const secret = 'test-secret-186-key';
  const nowSec = Math.floor(Date.now() / 1000);
  const sealed = await sealTokenCookie({ shop: 'acme.myshopify.com', accessToken: 'shpat_dead', iat: nowSec, exp: nowSec + 3600 }, secret);
  const revokedRes = await worker.fetch(new Request('https://app.eurocompliancestudio.com/api/scan?shop=acme.myshopify.com&after=eyJjdXJzb3IiOjF9', {
    headers: { cookie: `ut_shopify_sess=${encodeURIComponent(sealed)}` },
  }), { SHOPIFY_API_SECRET: secret }, {});
  assert.equal(revokedRes.status, 401);
  assert.match(revokedRes.headers.get('set-cookie') || '', /Max-Age=0/);

  // Cross-origin cookie CSRF on POST /api/billing/subscribe must be rejected with 403
  const csrfRes = await worker.fetch(new Request('https://app.eurocompliancestudio.com/api/billing/subscribe', {
    method: 'POST',
    headers: {
      origin: 'https://evil.example.net',
      cookie: `ut_shopify_sess=${encodeURIComponent(sealed)}`,
    },
  }), { SHOPIFY_API_SECRET: secret }, {});
  assert.equal(csrfRes.status, 403);

  const fetchSiteRes = await worker.fetch(new Request('https://app.eurocompliancestudio.com/api/billing/subscribe', {
    method: 'POST',
    headers: {
      'sec-fetch-site': 'cross-site',
      cookie: `ut_shopify_sess=${encodeURIComponent(sealed)}`,
    },
  }), { SHOPIFY_API_SECRET: secret }, {});
  assert.equal(fetchSiteRes.status, 403);

  // Session token JWT must reject non-exact iss paths, query strings, and fragments
  const b64u = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  const hmacKey = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const signJwt = async (payload) => {
    const body = `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u(payload)}`;
    const sig = Buffer.from(await crypto.subtle.sign('HMAC', hmacKey, new TextEncoder().encode(body))).toString('base64url');
    return `${body}.${sig}`;
  };
  const basePayload = { aud: 'cid-1', dest: 'https://acme.myshopify.com', sub: '1', nbf: nowSec - 10, iat: nowSec - 10, exp: nowSec + 300 };
  for (const badIss of [
    'https://acme.myshopify.com/admin/extra',
    'https://acme.myshopify.com/admin?x=1',
    'https://acme.myshopify.com/admin#frag',
    'https://acme.myshopify.com/',
  ]) {
    const out = await verifySessionTokenJwtDetailed(await signJwt({ ...basePayload, iss: badIss }), 'cid-1', secret);
    assert.equal(out.ok, false, `must reject iss=${badIss}`);
  }
  const okJwt = await verifySessionTokenJwtDetailed(await signJwt({ ...basePayload, iss: 'https://acme.myshopify.com/admin' }), 'cid-1', secret);
  assert.equal(okJwt.ok, true);
  assert.equal(okJwt.shop, 'acme.myshopify.com');
});

test('v1.8.9: cold Range MP4 populates caches.default so 2nd Range request hits edge cache (upstreamCalls === 1)', async (t) => {
  const cacheStore = new Map();
  const waitPromises = [];
  const origCaches = globalThis.caches;
  globalThis.caches = {
    default: {
      async match(req) { const r = cacheStore.get(req.url); return r ? r.clone() : undefined; },
      async put(req, resp) { cacheStore.set(req.url, resp.clone()); },
    },
  };
  let upstreamCalls = 0;
  let upstreamSawRange = false;
  const videoBytes = '0123456789abcdefGHIJKLMNOPQRSTUV';
  t.mock.method(globalThis, 'fetch', async (_url, opts) => {
    upstreamCalls++;
    if (opts?.headers?.range) upstreamSawRange = true;
    return new Response(videoBytes, {
      status: 200,
      headers: { 'content-type': 'video/mp4', 'content-length': String(videoBytes.length), etag: '"mp4-v189"' },
    });
  });
  try {
    const ctx = { waitUntil: (p) => waitPromises.push(p) };
    const r1 = await worker.fetch(new Request('https://app.eurocompliancestudio.com/demo.mp4', {
      headers: { range: 'bytes=0-7' },
    }), {}, ctx);
    assert.equal(r1.status, 206);
    assert.equal(r1.headers.get('content-range'), 'bytes 0-7/32');
    assert.equal(r1.headers.get('content-length'), '8');
    assert.equal(r1.headers.get('accept-ranges'), 'bytes');
    assert.equal(r1.headers.get('etag'), '"mp4-v189"');
    assert.equal(await r1.text(), '01234567');
    assert.equal(upstreamSawRange, false, 'Cold single-range MP4 fetch must request full 200 asset without Range header');
    await Promise.all(waitPromises);
    assert.equal(upstreamCalls, 1);

    const r2 = await worker.fetch(new Request('https://app.eurocompliancestudio.com/demo.mp4', {
      headers: { range: 'bytes=8-15' },
    }), {}, ctx);
    assert.equal(r2.status, 206);
    assert.equal(r2.headers.get('content-range'), 'bytes 8-15/32');
    assert.equal(r2.headers.get('content-length'), '8');
    assert.equal(r2.headers.get('accept-ranges'), 'bytes');
    assert.equal(r2.headers.get('etag'), '"mp4-v189"');
    assert.equal(await r2.text(), '89abcdef');
    assert.equal(upstreamCalls, 1, 'Second Range request must be served from caches.default');

    const r416 = await worker.fetch(new Request('https://app.eurocompliancestudio.com/demo.mp4', {
      headers: { range: 'bytes=100-120' },
    }), {}, ctx);
    assert.equal(r416.status, 416);
    assert.equal(r416.headers.get('content-range'), 'bytes */32');
    assert.equal(upstreamCalls, 1);
  } finally {
    globalThis.caches = origCaches;
  }
});

test('v1.8.9: forged or expired OAuth hmac on GET / preserves valid session (200, no 302, no state cookie overwrite)', async () => {
  const secret = 'test-secret-189-hmac';
  const env = { SHOPIFY_API_KEY: 'cid-189', SHOPIFY_API_SECRET: secret };
  const nowSec = Math.floor(Date.now() / 1000);
  const sealed = await sealTokenCookie({ shop: 'acme.myshopify.com', accessToken: 'shpat_live', iat: nowSec, exp: nowSec + 3600 }, secret);
  const signParams = (params) => {
    const sp = new URLSearchParams(params);
    const pairs = [...sp.entries()].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    const msg = pairs.map(([k, v]) => `${k}=${v}`).join('&');
    sp.set('hmac', crypto.createHmac('sha256', secret).update(msg, 'utf8').digest('hex'));
    return sp.toString();
  };

  // Forged HMAC with future timestamp must NOT bypass valid session or overwrite ut_oauth_state
  const forged = await worker.fetch(new Request(`https://app.eurocompliancestudio.com/?shop=acme.myshopify.com&hmac=deadbeef&timestamp=${nowSec + 9999}`, {
    headers: { cookie: `ut_shopify_sess=${encodeURIComponent(sealed)}` },
  }), env, {});
  assert.equal(forged.status, 200);
  assert.equal(forged.headers.get('location'), null);
  assert.equal(forged.headers.get('set-cookie'), null);

  // Valid HMAC with expired timestamp (>300s old) must NOT trigger OAuth redirect
  const expiredQuery = signParams({ shop: 'acme.myshopify.com', timestamp: String(nowSec - 600) });
  const expired = await worker.fetch(new Request(`https://app.eurocompliancestudio.com/?${expiredQuery}`), env, {});
  assert.equal(expired.status, 200);
  assert.equal(expired.headers.get('set-cookie'), null);

  // Valid HMAC with fresh timestamp and NO session triggers legitimate OAuth 302
  const validQuery = signParams({ shop: 'acme.myshopify.com', timestamp: String(nowSec) });
  const legit = await worker.fetch(new Request(`https://app.eurocompliancestudio.com/?${validQuery}`), env, {});
  assert.equal(legit.status, 302);
  assert.match(legit.headers.get('location') || '', /^https:\/\/acme\.myshopify\.com\/admin\/oauth\/authorize\?/);
  assert.match(legit.headers.get('set-cookie') || '', /ut_oauth_state=/);
});

test('v1.8.9: /llms.txt 503 partial scoring, variants_truncated_count banner, 405 Method Not Allowed, Vary header, and 2MB JSON cap', async (t) => {
  // 1. /llms.txt 503 -> honest partial readiness (no silent -25 penalty as if missing)
  t.mock.method(globalThis, 'fetch', async (url) => {
    const u = String(url);
    if (u.includes('/products.json')) {
      return Response.json({
        products: [{ id: 1, handle: 'flask', title: 'Trail Flask', vendor: 'North', variants: [{ barcode: '0123456789012', price: '20.00' }] }],
      });
    }
    if (u.endsWith('/llms.txt')) return new Response('Service Unavailable', { status: 503 });
    if (u.endsWith('/.well-known/ucp')) return Response.json({ ucp: { version: '2026-08-25' } });
    if (u.includes('economie.gouv.fr')) {
      return Response.json({ results: [{ numero_fiche: 'R-1', marque_produit: 'OtherBrand', libelle: 'Item', identification_produits: ['9999999999999$L1$2026-12-01'] }] });
    }
    return new Response(null, { status: 503 });
  });
  const scanRes = await worker.fetch(new Request('https://app.eurocompliancestudio.com/api/scan?shop=partial-probe.example'), {}, {});
  assert.equal(scanRes.status, 200);
  const scanJson = await scanRes.json();
  assert.equal(scanJson.llms_status, 'unavailable');
  assert.equal(scanJson.ucp_status, 'found');
  assert.equal(scanJson.score_breakdown.llms, null);
  assert.equal(scanJson.score_breakdown.ucp, 15);
  assert.equal(scanJson.readiness.partial, true);
  assert.equal(scanJson.readiness.status, 'partial');
  assert.deepEqual(scanJson.readiness.unverified_checks, ['/llms.txt']);
  assert.equal(scanJson.readiness.verified_points, 75);
  assert.equal(scanJson.readiness.verified_max, 75);
  assert.deepEqual(scanJson.readiness.score_range, [75, 100]);

  // 2. Client UI renders Unverified guidance (not misleading create guidance) + variants_truncated_count banner
  const rootRes = await worker.fetch(new Request('https://app.eurocompliancestudio.com/'), {}, {});
  assert.equal(rootRes.status, 200);
  assert.equal(rootRes.headers.get('vary'), 'Cookie, Authorization');
  const rootEtag = rootRes.headers.get('etag');
  const root304 = await worker.fetch(new Request('https://app.eurocompliancestudio.com/', { headers: { 'if-none-match': rootEtag } }), {}, {});
  assert.equal(root304.status, 304);
  assert.equal(root304.headers.get('vary'), 'Cookie, Authorization');

  const html = await rootRes.text();
  const scriptSrc = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)].filter((m) => !/\bsrc\s*=/i.test(m[1]))[0][2];
  const client = new Function('document', 'window', 'fetch', 'setTimeout', 'clearTimeout', `${scriptSrc}\nreturn { renderReport, renderCoverage, renderReadiness };`)(
    { getElementById: () => ({ value: 'partial-probe.example' }) },
    { addEventListener() {} },
    async () => new Response(''),
    () => 1,
    () => {},
  );
  const renderedPartial = client.renderReport(scanJson);
  assert.match(renderedPartial, /75–100\/100/);
  assert.match(renderedPartial, /Unverified \(storefront timed out — retry\)/);
  assert.match(renderedPartial, /Unverified \(25 pts\)/);
  assert.doesNotMatch(renderedPartial, /Check \/llms\.txt on your storefront and review the draft below before publishing/);

  const truncatedReport = buildScanReport({
    domain: 'variants.myshopify.com',
    products: [
      { id: '1', handle: 'tee', title: 'Cotton Tee', vendor: 'North', moreVariants: true, variants: [{ barcode: '0123456789012', price: '20' }] },
      { id: '2', handle: 'hat', title: 'Wool Hat', vendor: 'North', moreVariants: true, variants: [{ barcode: '0123456789013', price: '15' }] },
    ],
    catalogSource: 'shopify_admin_graphql',
    prodStatus: 200,
    records: [{ source: 'FR_RAPPELCONSO', reference: 'R-9', brand: 'Other', gtins: ['99999999'] }],
    sources: [{ source: 'FR_RAPPELCONSO', name: 'RappelConso', notices: 1, with_barcodes: 1, available: true }],
    llms: 'found',
    ucp: 'found',
  });
  assert.equal(truncatedReport.variants_truncated_count, 2);
  const coverageHtml = client.renderCoverage(truncatedReport, []);
  assert.match(coverageHtml, /Partial variant coverage/);
  assert.match(coverageHtml, /2 products have more than 10 variants\. Variants 11\+ were not recall-screened/);

  // 3. 405 Method Not Allowed with Allow + Cache-Control: no-store
  for (const [method, path, expectedAllow] of [
    ['POST', '/health', 'GET, HEAD'],
    ['PUT', '/health', 'GET, HEAD'],
    ['DELETE', '/health', 'GET, HEAD'],
    ['POST', '/', 'GET, HEAD'],
    ['PUT', '/app', 'GET, HEAD'],
    ['DELETE', '/app', 'GET, HEAD'],
    ['POST', '/api/scan', 'GET'],
    ['POST', '/api/billing/status', 'GET'],
    ['GET', '/api/billing/subscribe', 'POST'],
    ['POST', '/auth', 'GET'],
    ['POST', '/auth/callback', 'GET'],
  ]) {
    const r405 = await worker.fetch(new Request(`https://app.eurocompliancestudio.com${path}`, { method }), {}, {});
    assert.equal(r405.status, 405, `Expected 405 for ${method} ${path}`);
    assert.equal(r405.headers.get('allow'), expectedAllow, `Expected Allow: ${expectedAllow} on ${method} ${path}`);
    assert.equal(r405.headers.get('cache-control'), 'no-store', `Expected no-store on ${method} ${path}`);
  }

  // 4. Bounded 2 MB JSON read on Shopify Admin GraphQL rejects oversized streaming payload
  t.mock.method(globalThis, 'fetch', async () => {
    let sent = 0;
    const chunk = new Uint8Array(262_144).fill(32);
    return new Response(new ReadableStream({
      pull(controller) {
        if (sent++ >= 12) { controller.close(); return; }
        controller.enqueue(chunk);
      },
    }), { status: 200, headers: { 'content-type': 'application/json' } });
  });
  await assert.rejects(() => fetchActiveAppSubscriptions('acme.myshopify.com', 'tok'), /exceeds size limit/i);

  // 5. Apex v2: 5,000-char ?shop= parameter is truncated/ignored and never evicts cached public root ETag
  const apexRoot1 = await worker.fetch(new Request('https://app.eurocompliancestudio.com/'), {}, {});
  assert.equal(apexRoot1.status, 200);
  const apexRootEtag = apexRoot1.headers.get('etag');
  assert.ok(apexRootEtag);
  const longShop = 'a'.repeat(5000) + '.com';
  const spamRes = await worker.fetch(new Request(`https://app.eurocompliancestudio.com/?shop=${longShop}`), {}, {});
  assert.equal(spamRes.status, 200);
  const spamHtml = await spamRes.text();
  assert.equal(spamHtml.includes(longShop), false, 'Oversized ?shop= must not be reflected into HTML');
  const apexRoot304 = await worker.fetch(new Request('https://app.eurocompliancestudio.com/', { headers: { 'if-none-match': apexRootEtag } }), {}, {});
  assert.equal(apexRoot304.status, 304);
});

test('v1.8.9 red-team regressions: >2MB cold Range fallback (Content-Length & chunked), non-200 bodyTimer cleanup, and mobile .pages a 44px cascade', async (t) => {
  const origCaches = globalThis.caches;
  const cacheStore = new Map();
  globalThis.caches = {
    default: {
      async match(req) { const r = cacheStore.get(req.url); return r ? r.clone() : undefined; },
      async put(req, resp) { cacheStore.set(req.url, resp.clone()); },
    },
  };
  try {
    // 1. P0: Content-Length: 3000000 cold Range -> cancels 200 stream, falls back to direct Range 206, cacheStore stays empty
    let clCanceled = false;
    let calls = 0;
    t.mock.method(globalThis, 'fetch', async (_url, opts) => {
      calls++;
      if (!opts?.headers?.range) {
        return new Response(new ReadableStream({
          pull(controller) { controller.enqueue(new Uint8Array(64)); },
          cancel() { clCanceled = true; },
        }), { status: 200, headers: { 'content-type': 'video/mp4', 'content-length': '3000000' } });
      }
      assert.equal(opts.headers.range, 'bytes=0-7');
      return new Response('BIGVIDEO', {
        status: 206,
        headers: { 'content-type': 'video/mp4', 'content-range': 'bytes 0-7/3000000', 'content-length': '8', etag: '"big-cl"' },
      });
    });
    const rCl = await worker.fetch(new Request('https://app.eurocompliancestudio.com/demo.mp4', {
      headers: { range: 'bytes=0-7' },
    }), {}, {});
    assert.equal(rCl.status, 206);
    assert.equal(rCl.headers.get('content-range'), 'bytes 0-7/3000000');
    assert.equal(rCl.headers.get('etag'), '"big-cl"');
    assert.equal(await rCl.text(), 'BIGVIDEO');
    assert.equal(calls, 2);
    assert.equal(clCanceled, true, 'Oversize Content-Length upstream stream must be canceled');
    assert.equal(cacheStore.size, 0, 'Oversize >2MB asset must NOT populate caches.default');

    // 2. P0: Chunked >2 MiB cold Range (no Content-Length) -> aborts stream past 2 MiB, falls back to direct Range 206, cacheStore stays empty
    let chunkedCanceled = false;
    let chunkedCalls = 0;
    const chunk256k = new Uint8Array(262_144).fill(65);
    t.mock.method(globalThis, 'fetch', async (_url, opts) => {
      chunkedCalls++;
      if (!opts?.headers?.range) {
        let emitted = 0;
        return new Response(new ReadableStream({
          pull(controller) {
            if (emitted++ >= 12) { controller.close(); return; }
            controller.enqueue(chunk256k);
          },
          cancel() { chunkedCanceled = true; },
        }), { status: 200, headers: { 'content-type': 'video/mp4' } });
      }
      assert.equal(opts.headers.range, 'bytes=10-17');
      return new Response('CHUNKED!', {
        status: 206,
        headers: { 'content-type': 'video/mp4', 'content-range': 'bytes 10-17/3145728', 'content-length': '8', etag: '"big-chunked"' },
      });
    });
    const rChunked = await worker.fetch(new Request('https://app.eurocompliancestudio.com/walkthrough-1.7.mp4', {
      headers: { range: 'bytes=10-17' },
    }), {}, {});
    assert.equal(rChunked.status, 206);
    assert.equal(rChunked.headers.get('content-range'), 'bytes 10-17/3145728');
    assert.equal(rChunked.headers.get('etag'), '"big-chunked"');
    assert.equal(await rChunked.text(), 'CHUNKED!');
    assert.equal(chunkedCalls, 2);
    assert.equal(chunkedCanceled, true, 'Overflowing chunked stream must be canceled');
    assert.equal(cacheStore.size, 0, 'Overflowing chunked >2MiB asset must NOT populate caches.default');

    // 3. P1: Non-200 cold Range responses (416, 404, 500, 502, 503) must ALWAYS clear the 12s bodyTimer
    const origSetTimeout = globalThis.setTimeout;
    const origClearTimeout = globalThis.clearTimeout;
    const active12sTimers = new Set();
    let nextFakeTimerId = 90000;
    t.mock.method(globalThis, 'setTimeout', (fn, ms, ...args) => {
      if (ms === 12000) {
        const id = ++nextFakeTimerId;
        active12sTimers.add(id);
        return id;
      }
      return origSetTimeout(fn, ms, ...args);
    });
    t.mock.method(globalThis, 'clearTimeout', (id) => {
      if (active12sTimers.delete(id)) return;
      origClearTimeout(id);
    });
    for (const [status, expectedStatus] of [[416, 416], [404, 502], [500, 502], [502, 502], [503, 502]]) {
      t.mock.method(globalThis, 'fetch', async () => new Response('err', {
        status,
        headers: status === 416 ? { 'content-range': 'bytes */100' } : {},
      }));
      const res = await worker.fetch(new Request('https://app.eurocompliancestudio.com/demo.mp4', {
        headers: { range: 'bytes=0-7' },
      }), {}, {});
      assert.equal(res.status, expectedStatus, `Cold Range upstream ${status} should yield ${expectedStatus}`);
      assert.equal(active12sTimers.size, 0, `12s bodyTimer leaked on cold Range upstream status=${status}`);
    }
  } finally {
    globalThis.caches = origCaches;
  }

  // 4. P2: Desktop .pages a (36px) must precede @media (max-width: 560px) so mobile 44px touch target is never overridden
  const pageHtml = await (await worker.fetch(new Request('https://app.eurocompliancestudio.com/'), {}, {})).text();
  const desktopMatch = /\.pages a\s*\{display:inline-flex;align-items:center;min-height:36px\}/.exec(pageHtml);
  const mobileMediaMatch = /@media\s*\(max-width:\s*560px\)/.exec(pageHtml);
  const mobileMatch = /\.header a,\.foot a,\.alert a,\.pages a\s*\{display:inline-flex;align-items:center;min-height:44px\}/.exec(pageHtml);
  assert.ok(desktopMatch && desktopMatch.index > 0, 'Desktop .pages a 36px rule must exist');
  assert.ok(mobileMediaMatch && mobileMediaMatch.index > desktopMatch.index, 'Desktop .pages a rule must appear BEFORE @media (max-width: 560px)');
  assert.ok(mobileMatch && mobileMatch.index > mobileMediaMatch.index, 'Mobile 44px rule must appear inside @media (max-width: 560px)');
  assert.equal(/\.pages a\s*\{/.test(pageHtml.slice(mobileMatch.index + mobileMatch[0].length)), false, 'No .pages a rule may appear after mobile 44px media rule');
});

test('Omega v3: same-site CSRF 403, chunked 200 non-caching, malformed cold Range skips 2MB warm, and traefik.me/localho.st SSRF blocked', async (t) => {
  // 1) Sec-Fetch-Site: same-site cookie CSRF rejected with 403
  const sameSiteRes = await worker.fetch(new Request('https://app.eurocompliancestudio.com/api/billing/subscribe', {
    method: 'POST',
    headers: { 'sec-fetch-site': 'same-site', cookie: 'ut_shopify_sess=abc' },
  }), {}, {});
  assert.equal(sameSiteRes.status, 403);

  // 2) Malformed Range on cold cache forwards Range directly (does NOT warm full 2MB asset into edgeCache)
  const origCaches = globalThis.caches;
  const cacheStore = new Map();
  globalThis.caches = {
    default: {
      async match(req) { const r = cacheStore.get(typeof req === 'string' ? req : req.url); return r ? r.clone() : undefined; },
      async put(req, res) { cacheStore.set(typeof req === 'string' ? req : req.url, res.clone()); },
    },
  };
  let seenForwardedRange = null;
  try {
    t.mock.method(globalThis, 'fetch', async (_url, opts) => {
      seenForwardedRange = opts?.headers?.range ?? null;
      return new Response(null, { status: 416, headers: { 'content-range': 'bytes */100' } });
    });
    const badRangeRes = await worker.fetch(new Request('https://app.eurocompliancestudio.com/demo.mp4', {
      headers: { range: 'items=0-3' },
    }), {}, {});
    assert.equal(badRangeRes.status, 416);
    assert.equal(seenForwardedRange, 'items=0-3');
    assert.equal(cacheStore.size, 0, 'Malformed cold Range must not warm full video into cache');

    // 3) Chunked 200 without Content-Length must NOT enter edgeCache when maxCacheBytes is set
    t.mock.method(globalThis, 'fetch', async () => new Response('chunked-video', { status: 200 }));
    const chunkedRes = await worker.fetch(new Request('https://app.eurocompliancestudio.com/demo.mp4'), {}, {});
    assert.equal(chunkedRes.status, 200);
    assert.equal(cacheStore.size, 0, 'Chunked 200 without Content-Length must bypass edgeCache');
  } finally {
    globalThis.caches = origCaches;
  }

  // 4) SSRF blocks traefik.me & localho.st
  for (const blocked of ['127.0.0.1.traefik.me', 'traefik.me', 'app.localho.st', 'localho.st']) {
    const r = await worker.fetch(new Request(`https://app.eurocompliancestudio.com/api/scan?shop=${blocked}`), {}, {});
    assert.equal(r.status, 400, `Expected 400 SSRF block for ${blocked}`);
  }
});

test('v1.8.10 Mutant #7 & #8 boundaries: JWT CLOCK_SKEW_SEC=10, cookie opened.iat+5, and /proof-billing.png + /demo.mp4 Content-Length guard', async (t) => {
  const secret = 'mutant-78-secret';
  const apiKey = 'mutant-78-key';
  const env = { SHOPIFY_API_KEY: apiKey, SHOPIFY_API_SECRET: secret };
  const nowSec = Math.floor(Date.now() / 1000);
  const b64u = (v) => Buffer.from(JSON.stringify(v)).toString('base64url');
  const signJwt = (payload) => {
    const body = `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u(payload)}`;
    return `${body}.${crypto.createHmac('sha256', secret).update(body).digest('base64url')}`;
  };
  const basePayload = { aud: apiKey, dest: 'https://acme.myshopify.com', iss: 'https://acme.myshopify.com/admin', sub: '7' };

  // Mutant #7a: exact JWT CLOCK_SKEW_SEC = 10 boundaries (nbf: +10 pass / +11 fail; exp: -9 pass / -10 & -11 fail)
  assert.equal((await verifySessionTokenJwtDetailed(signJwt({ ...basePayload, nbf: nowSec + 10, exp: nowSec + 60 }), apiKey, secret, nowSec)).ok, true);
  assert.equal((await verifySessionTokenJwtDetailed(signJwt({ ...basePayload, nbf: nowSec + 11, exp: nowSec + 60 }), apiKey, secret, nowSec)).reason, 'not_yet_valid');
  assert.equal((await verifySessionTokenJwtDetailed(signJwt({ ...basePayload, exp: nowSec - 9 }), apiKey, secret, nowSec)).ok, true);
  assert.equal((await verifySessionTokenJwtDetailed(signJwt({ ...basePayload, exp: nowSec - 10 }), apiKey, secret, nowSec)).reason, 'expired');
  assert.equal((await verifySessionTokenJwtDetailed(signJwt({ ...basePayload, exp: nowSec - 11 }), apiKey, secret, nowSec)).reason, 'expired');

  // Mutant #7b: exact cookie opened.iat + 5 boundary (reqTs === opened.iat + 5 preserves session; +6 triggers valid-HMAC OAuth re-auth)
  const sp = new URLSearchParams({ shop: 'acme.myshopify.com', timestamp: String(nowSec) });
  const msg = [...sp.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1)).map(([k, v]) => `${k}=${v}`).join('&');
  sp.set('hmac', crypto.createHmac('sha256', secret).update(msg, 'utf8').digest('hex'));
  const cookiePlus5 = await sealTokenCookie({ shop: 'acme.myshopify.com', accessToken: 'shpat_p5', iat: nowSec - 5, exp: nowSec + 600 }, secret);
  const cookiePlus6 = await sealTokenCookie({ shop: 'acme.myshopify.com', accessToken: 'shpat_p6', iat: nowSec - 6, exp: nowSec + 600 }, secret);
  const r5 = await worker.fetch(new Request(`https://app.eurocompliancestudio.com/?${sp.toString()}`, {
    headers: { cookie: `ut_shopify_sess=${encodeURIComponent(cookiePlus5)}` },
  }), env, {});
  assert.equal(r5.status, 200);
  assert.equal(r5.headers.get('location'), null);
  assert.equal(r5.headers.get('set-cookie'), null);
  const r6 = await worker.fetch(new Request(`https://app.eurocompliancestudio.com/?${sp.toString()}`, {
    headers: { cookie: `ut_shopify_sess=${encodeURIComponent(cookiePlus6)}` },
  }), env, {});
  assert.equal(r6.status, 302);
  assert.match(r6.headers.get('location') || '', /^https:\/\/acme\.myshopify\.com\/admin\/oauth\/authorize\?/);
  assert.match(r6.headers.get('set-cookie') || '', /ut_oauth_state=/);

  // Mutant #8: /proof-billing.png & /demo.mp4 with omitted Content-Length or Content-Length: '10000000' NEVER call caches.default.put
  const origCaches = globalThis.caches;
  let putCount = 0;
  globalThis.caches = {
    default: {
      async match() { return undefined; },
      async put() { putCount++; },
    },
  };
  try {
    for (const path of ['/proof-billing.png', '/demo.mp4']) {
      for (const headers of [{}, { 'content-length': '10000000' }, { 'content-length': '0' }, { 'content-length': '1e2' }]) {
        putCount = 0;
        const waitPromises = [];
        t.mock.method(globalThis, 'fetch', async () => new Response('asset-data', { status: 200, headers }));
        const res = await worker.fetch(new Request(`https://app.eurocompliancestudio.com${path}`), env, { waitUntil: (p) => waitPromises.push(p) });
        assert.equal(res.status, 200);
        await res.arrayBuffer();
        await Promise.all(waitPromises);
        assert.equal(putCount, 0, `${path} with ${JSON.stringify(headers)} must never call caches.default.put`);
      }
      putCount = 0;
      const waitPromises = [];
      t.mock.method(globalThis, 'fetch', async () => new Response('abcd', { status: 200, headers: { 'content-length': '4' } }));
      const okRes = await worker.fetch(new Request(`https://app.eurocompliancestudio.com${path}`), env, { waitUntil: (p) => waitPromises.push(p) });
      assert.equal(okRes.status, 200);
      await okRes.arrayBuffer();
      await Promise.all(waitPromises);
      assert.equal(putCount, 1, `${path} with valid content-length: 4 must cache`);
    }
  } finally {
    globalThis.caches = origCaches;
  }
});

test('v4.0 P0 regression: getPublicFile sends explicit Ultrathink User-Agent header on public storefront requests', async (t) => {
  const seenHeaders = [];
  t.mock.method(globalThis, 'fetch', async (url, init) => {
    const u = String(url);
    if (u.includes('example-shop.com')) {
      seenHeaders.push({ url: u, ua: init?.headers?.['user-agent'] || init?.headers?.['User-Agent'] || '' });
      if (u.includes('/products.json')) {
        return new Response(JSON.stringify({ products: [{ id: 1, handle: 'demo-mug', title: 'Demo Mug', vendor: 'Demo', variants: [] }] }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      return new Response('not found', { status: 404 });
    }
    if (u.includes('rappel')) return new Response(JSON.stringify({ results: [] }), { status: 200, headers: { 'content-type': 'application/json' } });
    return new Response(JSON.stringify([]), { status: 200, headers: { 'content-type': 'application/json' } });
  });
  const res = await worker.fetch(new Request('https://app.eurocompliancestudio.com/api/scan?shop=example-shop.com'), {}, { waitUntil() {} });
  assert.equal(res.status, 200);
  const report = await res.json();
  assert.equal(report.products_scanned, 1);
  assert.ok(seenHeaders.length >= 1, 'Expected at least one storefront fetch');
  for (const req of seenHeaders) {
    assert.match(req.ua, /^Ultrathink Labs\//, `Expected explicit Ultrathink User-Agent on ${req.url}, got: ${JSON.stringify(req.ua)}`);
  }
});

test('v1.8.11 P0: getPublicFile preserves apex/www & myshopify redirect host in links/fallback and blocks arbitrary/private cross-domain hops', async (t) => {
  const EXPECTED_UA = `Ultrathink Labs/${pkg.version} (+https://app.eurocompliancestudio.com)`;
  const seen = [];
  t.mock.method(globalThis, 'fetch', async (url, init) => {
    const u = new URL(String(url));
    if (u.hostname.includes('economie.gouv.fr') || u.hostname.includes('saferproducts.gov')) {
      return Response.json([]);
    }
    seen.push({
      href: u.href,
      ua: init?.headers?.['user-agent'] || init?.headers?.['User-Agent'] || '',
      lang: init?.headers?.['accept-language'] || '',
      accept: init?.headers?.accept || '',
    });
    if (u.hostname === 'brand.example' && u.pathname === '/products.json') {
      return Response.redirect('https://www.brand.example/products.json?limit=25', 301);
    }
    if (u.hostname === 'www.brand.example' && u.pathname === '/products.json') {
      return Response.json({ products: [{ id: 1, handle: 'demo-mug', title: 'Demo Mug', vendor: 'Brand', variants: [] }] });
    }
    if (u.hostname === 'www.brand.example' && u.pathname === '/llms.txt') {
      return new Response('# Brand Store\n- Mug\n', { status: 200 });
    }
    if (u.hostname === 'www.brand.example' && u.pathname === '/.well-known/ucp') {
      return Response.json({ ucp: { version: '2026-08-25' } });
    }
    return new Response('not found', { status: 404 });
  });
  const report = await scanShopifyStore('brand.example');
  assert.equal(report.products_scanned, 1);
  assert.equal(report.llms_status, 'found');
  assert.equal(report.ucp_status, 'found');
  assert(report.generated_llms_txt.includes('https://www.brand.example/products/demo-mug'), 'Product links must preserve redirected www host');
  assert(report.generated_llms_txt.includes('https://www.brand.example/sitemap.xml'), 'Sitemap link must preserve redirected www host');
  assert(seen.some((r) => r.href === 'https://www.brand.example/llms.txt'), 'checkFile must reuse redirected host for /llms.txt');
  assert(seen.some((r) => r.href === 'https://www.brand.example/.well-known/ucp'), 'checkFile must reuse redirected host for /.well-known/ucp');
  for (const req of seen) {
    assert.equal(req.ua, EXPECTED_UA);
    assert.equal(req.lang, 'en-US,en;q=0.9');
    assert.ok(req.accept);
  }

  // Redirect host preserved into sitemap fallback when redirected products.json returns 404
  const fallbackHosts = [];
  t.mock.method(globalThis, 'fetch', async (url) => {
    const u = new URL(String(url));
    if (u.hostname.includes('economie.gouv.fr') || u.hostname.includes('saferproducts.gov')) return Response.json([]);
    fallbackHosts.push(`${u.hostname}${u.pathname}`);
    if (u.hostname === 'shop-apex.example' && u.pathname === '/products.json') {
      return Response.redirect('https://www.shop-apex.example/products.json', 301);
    }
    if (u.hostname === 'www.shop-apex.example' && u.pathname === '/products.json') {
      return new Response('Not Found', { status: 404 });
    }
    if (u.hostname === 'www.shop-apex.example' && u.pathname === '/sitemap.xml') {
      return new Response('<urlset><url><loc>https://www.shop-apex.example/products/cap</loc><image:title>Cap</image:title></url></urlset>');
    }
    return new Response('Not Found', { status: 404 });
  });
  const fb = await scanShopifyStore('shop-apex.example');
  assert.equal(fb.catalog_source, 'sitemap_products_xml');
  assert(fallbackHosts.includes('www.shop-apex.example/sitemap.xml'), 'Sitemap fallback must target redirected host directly');
  assert(!fallbackHosts.includes('shop-apex.example/sitemap.xml'), 'Sitemap fallback must not re-hit pre-redirect apex host');

  // Arbitrary cross-domain, private/SSRF, non-HTTPS, port, credential, and malformed redirects must all fail closed cleanly
  const blockedTargets = [
    'https://evil-third-party.example/products.json',
    'https://127.0.0.1/products.json',
    'https://internal.lan/products.json',
    'https://app.eurocompliancestudio.com/health',
    'http://www.brand.example/products.json',
    'https://www.brand.example:8443/products.json',
    'https://user:pass@www.brand.example/products.json',
    'http://[invalid-location',
  ];
  for (const location of blockedTargets) {
    let secondHop = false;
    t.mock.method(globalThis, 'fetch', async (url) => {
      const u = new URL(String(url));
      if (u.hostname === 'brand.example' && u.pathname === '/products.json') {
        return new Response(null, { status: 302, headers: { location } });
      }
      secondHop = true;
      return Response.json({ products: [{ id: 9, handle: 'leaked', title: 'Leaked', variants: [] }] });
    });
    const blocked = await scanShopifyStore('brand.example');
    assert.equal(blocked.catalog_source, 'none', `Redirect to ${location} must be rejected`);
    assert.equal(secondHop, false, `Must never follow blocked redirect target ${location}`);
  }
});

test('v1.8.11 P1: strict HTTP 200 rejects 206, Content-Range, and cf-mitigated challenge on products.json, sitemapCatalog, and checkFile while canceling bodies', async (t) => {
  const makeTrackedResponse = (bodyText, init) => {
    let canceled = false;
    const stream = new ReadableStream({
      pull(controller) {
        controller.enqueue(new TextEncoder().encode(bodyText));
      },
      cancel() {
        canceled = true;
      },
    });
    return { resp: new Response(stream, init), wasCanceled: () => canceled };
  };

  // 1) products.json rejects cf-mitigated: challenge on HTTP 200 and cancels stream
  {
    const tracked = makeTrackedResponse('{"products":[{"id":1,"handle":"x","title":"X"}]}', {
      status: 200,
      headers: { 'cf-mitigated': 'challenge', 'content-type': 'text/html' },
    });
    t.mock.method(globalThis, 'fetch', async () => tracked.resp);
    const r = await scanShopifyStore('challenge-prod.example');
    assert.equal(r.catalog_source, 'none');
    assert.equal(tracked.wasCanceled(), true, 'products.json cf-mitigated challenge body must be canceled');
  }

  // 2) sitemapCatalog rejects 206, Content-Range, and cf-mitigated: challenge on both /sitemap.xml and child product sitemap
  for (const badInit of [
    { status: 206, headers: { 'content-type': 'application/xml' } },
    { status: 200, headers: { 'content-range': 'bytes 0-50/100', 'content-type': 'application/xml' } },
    { status: 200, headers: { 'cf-mitigated': 'Challenge', 'content-type': 'text/html' } },
  ]) {
    const xml = '<urlset><url><loc>https://sm.example/products/a</loc><image:title>A</image:title></url></urlset>';
    const indexTracked = makeTrackedResponse(xml, badInit);
    let childRequested = false;
    t.mock.method(globalThis, 'fetch', async (url) => {
      const p = new URL(String(url)).pathname;
      if (p === '/products.json') return new Response('', { status: 404 });
      if (p === '/sitemap.xml') return indexTracked.resp;
      if (p.includes('sitemap_products')) { childRequested = true; return new Response(xml, { status: 200 }); }
      return new Response('', { status: 404 });
    });
    const r1 = await scanShopifyStore('sm.example');
    assert.equal(r1.catalog_source, 'none', `sitemap.xml with ${JSON.stringify(badInit)} must fail closed`);
    assert.equal(childRequested, false, `Rejected sitemap.xml (${JSON.stringify(badInit)}) must not probe child sitemap`);
    assert.equal(indexTracked.wasCanceled(), true, `Rejected sitemap.xml body (${JSON.stringify(badInit)}) must be canceled`);

    const childTracked = makeTrackedResponse(xml, badInit);
    t.mock.method(globalThis, 'fetch', async (url) => {
      const p = new URL(String(url)).pathname;
      if (p === '/products.json') return new Response('', { status: 404 });
      if (p === '/sitemap.xml') {
        return new Response('<sitemapindex><sitemap><loc>https://sm.example/sitemap_products_1.xml</loc></sitemap></sitemapindex>');
      }
      if (p === '/sitemap_products_1.xml') return childTracked.resp;
      return new Response('', { status: 404 });
    });
    const r2 = await scanShopifyStore('sm.example');
    assert.equal(r2.catalog_source, 'none', `child sitemap with ${JSON.stringify(badInit)} must fail closed`);
    assert.equal(childTracked.wasCanceled(), true, `Rejected child sitemap body (${JSON.stringify(badInit)}) must be canceled`);
  }

  // 3) checkFile rejects 206, Content-Range, and cf-mitigated: challenge on /llms.txt and /.well-known/ucp
  for (const badInit of [
    { status: 206 },
    { status: 200, headers: { 'content-range': 'bytes 0-10/20' } },
    { status: 200, headers: { 'cf-mitigated': 'challenge' } },
  ]) {
    const llmsTracked = makeTrackedResponse('# Store\n- Item\n', badInit);
    const ucpTracked = makeTrackedResponse('{"ucp":{"version":"2026-08-25"}}', badInit);
    t.mock.method(globalThis, 'fetch', async (url) => {
      const u = new URL(String(url));
      if (u.hostname.includes('economie.gouv.fr') || u.hostname.includes('saferproducts.gov')) return Response.json([]);
      if (u.pathname === '/products.json') return Response.json({ products: [{ id: 1, handle: 'mug', title: 'Mug', variants: [] }] });
      if (u.pathname === '/llms.txt') return llmsTracked.resp;
      if (u.pathname === '/.well-known/ucp') return ucpTracked.resp;
      return new Response('', { status: 404 });
    });
    const r = await scanShopifyStore('check.example');
    assert.equal(r.llms_status, 'unavailable', `/llms.txt with ${JSON.stringify(badInit)} must be unavailable`);
    assert.equal(r.ucp_status, 'unavailable', `/.well-known/ucp with ${JSON.stringify(badInit)} must be unavailable`);
    assert.equal(llmsTracked.wasCanceled(), true, `/llms.txt body (${JSON.stringify(badInit)}) must be canceled`);
    assert.equal(ucpTracked.wasCanceled(), true, `/.well-known/ucp body (${JSON.stringify(badInit)}) must be canceled`);
  }
});

test('v1.8.11 P1: strict Content-Length pre-check on products.json & /.well-known/ucp, bounded prefix stream cancel on giant sitemap, numeric XML entities & www sitemap host', async (t) => {
  // 1) products.json Content-Length > 4MB pre-check rejects before acquiring reader or reading a single byte and cancels stream
  {
    let pullCalls = 0;
    let readerCalls = 0;
    let canceled = false;
    const stream = new ReadableStream({
      pull() { pullCalls++; throw new Error('Stream must not be read when Content-Length exceeds cap'); },
      cancel() { canceled = true; },
    }, { highWaterMark: 0 });
    const origGetReader = stream.getReader.bind(stream);
    stream.getReader = (...args) => { readerCalls++; return origGetReader(...args); };
    t.mock.method(globalThis, 'fetch', async () => new Response(stream, {
      status: 200,
      headers: { 'content-type': 'application/json', 'content-length': String(5 * 1024 * 1024) },
    }));
    const r = await scanShopifyStore('huge-prod.example');
    assert.equal(r.catalog_source, 'none');
    assert.equal(readerCalls, 0, 'Content-Length pre-check must reject products.json before calling getReader()');
    assert.equal(pullCalls, 0, 'Content-Length pre-check must reject products.json before pulling any bytes');
    assert.equal(canceled, true, 'Oversize products.json stream must be canceled');
  }

  // 2) /.well-known/ucp Content-Length > 64KB rejects with 0 reads -> unavailable; non-JSON HTML -> unrecognized
  {
    let ucpPulls = 0;
    let ucpReaders = 0;
    let ucpCanceled = false;
    const ucpStream = new ReadableStream({
      pull() { ucpPulls++; throw new Error('Stream must not be read'); },
      cancel() { ucpCanceled = true; },
    }, { highWaterMark: 0 });
    const origUcpReader = ucpStream.getReader.bind(ucpStream);
    ucpStream.getReader = (...args) => { ucpReaders++; return origUcpReader(...args); };
    t.mock.method(globalThis, 'fetch', async (url) => {
      const u = new URL(String(url));
      if (u.hostname.includes('economie.gouv.fr') || u.hostname.includes('saferproducts.gov')) return Response.json([]);
      if (u.pathname === '/products.json') return Response.json({ products: [{ id: 1, handle: 'mug', title: 'Mug', variants: [] }] });
      if (u.pathname === '/.well-known/ucp') {
        return new Response(ucpStream, { status: 200, headers: { 'content-length': String(100_000) } });
      }
      return new Response('', { status: 404 });
    });
    const rBig = await scanShopifyStore('big-ucp.example');
    assert.equal(rBig.ucp_status, 'unavailable');
    assert.equal(ucpReaders, 0);
    assert.equal(ucpPulls, 0);
    assert.equal(ucpCanceled, true);

    t.mock.method(globalThis, 'fetch', async (url) => {
      const u = new URL(String(url));
      if (u.hostname.includes('economie.gouv.fr') || u.hostname.includes('saferproducts.gov')) return Response.json([]);
      if (u.pathname === '/products.json') return Response.json({ products: [{ id: 1, handle: 'mug', title: 'Mug', variants: [] }] });
      if (u.pathname === '/.well-known/ucp') return new Response('<html>Not JSON</html>', { status: 200 });
      return new Response('', { status: 404 });
    });
    const rHtml = await scanShopifyStore('html-ucp.example');
    assert.equal(rHtml.ucp_status, 'unrecognized', 'Non-JSON 200 at /.well-known/ucp must remain unrecognized');
  }

  // 3) Giant >128KB streamed sitemap parses prefix cleanly, cancels stream, decodes numeric decimal & hex XML entities safely, and preserves www sitemap host without extra redirect hop
  {
    const requestedUrls = [];
    let sitemapChunksPulled = 0;
    let sitemapCanceled = false;
    let sitemapCancelAwaited = false;
    const prefixXml = '<urlset><url><loc>https://www.entity-shop.example/products/tea-cup</loc>'
      + '<image:title>Ben&#8217;s &#x2019;Tea&#x2019; &#x27;Oolong&#x27; &#34;Cup&#34; &#38; &#x1F375; &amp;#8217; &#38;quot; &#55296; &#xDFFF; &#x110000; &#0;</image:title></url>';
    const fillerChunk = new TextEncoder().encode('<!-- ' + 'x'.repeat(32_760) + ' -->');
    const bigSitemapStream = new ReadableStream({
      pull(controller) {
        sitemapChunksPulled++;
        if (sitemapChunksPulled === 1) {
          controller.enqueue(new TextEncoder().encode(prefixXml));
        } else if (sitemapChunksPulled <= 20) {
          controller.enqueue(fillerChunk);
        } else {
          controller.enqueue(new TextEncoder().encode('</urlset>'));
          controller.close();
        }
      },
      async cancel() {
        sitemapCanceled = true;
        await new Promise((resolve) => setTimeout(resolve, 15));
        sitemapCancelAwaited = true;
      },
    });
    t.mock.method(globalThis, 'fetch', async (url) => {
      const u = new URL(String(url));
      if (u.hostname.includes('economie.gouv.fr') || u.hostname.includes('saferproducts.gov')) return Response.json([]);
      requestedUrls.push(u.href);
      if (u.pathname === '/products.json') return new Response('', { status: 404 });
      if (u.hostname === 'entity-shop.example' && u.pathname === '/sitemap.xml') {
        return new Response('<sitemapindex><sitemap><loc>https://www.entity-shop.example/sitemap_products_1.xml?from=1&amp;to=50</loc></sitemap></sitemapindex>');
      }
      if (u.hostname === 'www.entity-shop.example' && u.pathname === '/sitemap_products_1.xml') {
        return new Response(bigSitemapStream, { status: 200, headers: { 'content-type': 'application/xml' } });
      }
      return new Response('', { status: 404 });
    });
    const r = await scanShopifyStore('entity-shop.example');
    assert.equal(r.catalog_source, 'sitemap_products_xml');
    assert.equal(r.products_scanned, 1);
    assert.equal(
      r.product_checks[0].title,
      `Ben\u2019s \u2019Tea\u2019 'Oolong' "Cup" & \u{1F375} &#8217; &quot; &#55296; &#xDFFF; &#x110000; &#0;`,
    );
    assert.equal(sitemapCanceled, true, 'Giant >128KB sitemap stream must be canceled after bounded prefix read');
    assert.equal(sitemapCancelAwaited, true, 'readBoundedText must await reader.cancel() before releasing lock and returning');
    assert(sitemapChunksPulled < 10, `Expected bounded prefix read (<10 chunks), pulled ${sitemapChunksPulled}`);
    assert(
      requestedUrls.includes('https://www.entity-shop.example/sitemap_products_1.xml?from=1&to=50'),
      'productSitemapTarget must preserve www host directly without extra apex redirect hop',
    );
    assert(
      !requestedUrls.some((x) => x.startsWith('https://entity-shop.example/sitemap_products_1.xml')),
      'Must not hit apex host for child sitemap when sitemap index advertised www host',
    );
    assert(r.generated_llms_txt.includes('https://www.entity-shop.example/products/tea-cup'));
  }
});

test('v1.8.11 Omega v4 WSL closure: block 2-hop cross-storefront redirect pivot, >64KB HTML soft-404 UCP -> unrecognized, CDATA literal & XML nonchars', async (t) => {
  // 1) [P1] 2-hop redirect pivot: evil-custom.example -> pivot-shop.myshopify.com -> victim-third-party.example MUST be blocked
  {
    const seenHosts = [];
    t.mock.method(globalThis, 'fetch', async (url) => {
      const u = new URL(String(url));
      if (u.hostname.includes('economie.gouv.fr') || u.hostname.includes('saferproducts.gov')) return Response.json([]);
      seenHosts.push(u.hostname);
      if (u.hostname === 'evil-custom.example') {
        return new Response('', { status: 302, headers: { location: 'https://pivot-shop.myshopify.com/products.json' } });
      }
      if (u.hostname === 'pivot-shop.myshopify.com') {
        return new Response('', { status: 302, headers: { location: 'https://victim-third-party.example/products.json' } });
      }
      return Response.json({ products: [{ id: 1, handle: 'victim', title: 'Victim Widget', variants: [] }] });
    });
    const r = await scanShopifyStore('evil-custom.example');
    assert.equal(r.catalog_source, 'none', '2-hop cross-storefront pivot must fail closed');
    assert.equal(r.products_scanned, 0);
    assert.equal(seenHosts.includes('victim-third-party.example'), false, 'Must never fetch victim third-party host');
  }

  // 2) [P2] >64 KiB HTTP 200 text/html soft-404 on /.well-known/ucp -> unrecognized (NOT partial/unavailable)
  {
    const bigHtml = '<!doctype html><html><body>' + 'x'.repeat(70_000) + '</body></html>';
    t.mock.method(globalThis, 'fetch', async (url) => {
      const u = new URL(String(url));
      if (u.hostname.includes('economie.gouv.fr') || u.hostname.includes('saferproducts.gov')) return Response.json([]);
      if (u.pathname === '/products.json') return Response.json({ products: [{ id: 1, handle: 'mug', title: 'Mug', variants: [] }] });
      if (u.pathname === '/llms.txt') return new Response('# Store\n- Mug\n', { status: 200, headers: { 'content-type': 'text/plain' } });
      if (u.pathname === '/.well-known/ucp') return new Response(bigHtml, { status: 200, headers: { 'content-type': 'text/html; charset=utf-8' } });
      return new Response('', { status: 404 });
    });
    const r = await scanShopifyStore('soft404-ucp.example');
    assert.equal(r.ucp_status, 'unrecognized');
    assert.equal(r.readiness.partial, false);
    assert.equal(r.readiness.verified_max, 100);
  }

  // 3) [P2] Sitemap CDATA preserves literal entities, rejects 0xFFFE/0xFFFF/C1 controls, and storeLocation decodes leading-zero amp
  {
    t.mock.method(globalThis, 'fetch', async (url) => {
      const u = new URL(String(url));
      if (u.hostname.includes('economie.gouv.fr') || u.hostname.includes('saferproducts.gov')) return Response.json([]);
      if (u.pathname === '/products.json') return new Response('', { status: 404 });
      if (u.pathname === '/sitemap.xml') {
        return new Response('<sitemapindex><sitemap><loc>https://cdata-shop.example/sitemap_products_1.xml?a=1&#038;b=2</loc></sitemap></sitemapindex>');
      }
      if (u.pathname === '/sitemap_products_1.xml') {
        return new Response('<urlset><url><loc>https://cdata-shop.example/products/mug</loc><image:title><![CDATA[A &amp; B &#39;literal&#39;]]>&#xfffe;&#x80;</image:title></url></urlset>');
      }
      return new Response('', { status: 404 });
    });
    const r = await scanShopifyStore('cdata-shop.example');
    assert.equal(r.catalog_source, 'sitemap_products_xml');
    assert.equal(r.products_scanned, 1);
    assert.equal(r.product_checks[0].title, "A &amp; B &#39;literal&#39;&#xfffe;&#x80;");
    assert.equal(r.product_checks[0].title.includes('\ufffe'), false);
  }
});

test('v1.8.12 P0: ReDoS elimination — 125 KB unclosed <sitemap>, <url>, <image:title>, and CDATA payloads parse in <10ms + Unicode İ index preservation', async (t) => {
  const N = 125_000;
  const sitemapTorture = '<sitemap>'.repeat(Math.floor(N / 9));
  const urlTorture = '<url>'.repeat(Math.floor(N / 5));
  const imgTitleTorture = '<urlset><url><loc>https://redos-img.example/products/mug</loc>'
    + '<image:title>'.repeat(Math.floor((N - 120) / 13)) + '</url></urlset>';
  const cdataTorture = '<urlset><url><loc>https://redos-cdata.example/products/cup</loc><image:title>'
    + '<![CDATA['.repeat(Math.floor((N - 160) / 9)) + '</image:title></url></urlset>';

  // 1) 125 KB <sitemap> torture on /sitemap.xml
  {
    t.mock.method(globalThis, 'fetch', async (url) => {
      const u = new URL(String(url));
      if (u.pathname === '/sitemap.xml') return new Response(sitemapTorture, { status: 200 });
      return new Response('', { status: 404 });
    });
    const t0 = performance.now();
    const r = await scanShopifyStore('redos-sitemap.example');
    const dt = performance.now() - t0;
    assert.equal(r.catalog_source, 'none');
    assert.ok(dt < 10, `125 KB <sitemap> torture took ${dt.toFixed(2)}ms (expected <10ms)`);
  }

  // 2) 125 KB <url> torture on /sitemap.xml
  {
    t.mock.method(globalThis, 'fetch', async (url) => {
      const u = new URL(String(url));
      if (u.pathname === '/sitemap.xml') return new Response(urlTorture, { status: 200 });
      return new Response('', { status: 404 });
    });
    const t0 = performance.now();
    const r = await scanShopifyStore('redos-url.example');
    const dt = performance.now() - t0;
    assert.equal(r.catalog_source, 'none');
    assert.ok(dt < 10, `125 KB <url> torture took ${dt.toFixed(2)}ms (expected <10ms)`);
  }

  // 3) 125 KB <image:title> torture on /sitemap.xml (still extracts valid product handle & completes <10ms)
  {
    t.mock.method(globalThis, 'fetch', async (url) => {
      const u = new URL(String(url));
      if (u.hostname.includes('economie.gouv.fr') || u.hostname.includes('saferproducts.gov')) return Response.json([]);
      if (u.pathname === '/sitemap.xml') return new Response(imgTitleTorture, { status: 200 });
      return new Response('', { status: 404 });
    });
    const t0 = performance.now();
    const r = await scanShopifyStore('redos-img.example');
    const dt = performance.now() - t0;
    assert.equal(r.catalog_source, 'sitemap_products_xml');
    assert.equal(r.products_scanned, 1);
    assert.equal(r.product_checks[0].title, 'mug');
    assert.ok(dt < 10, `125 KB <image:title> torture took ${dt.toFixed(2)}ms (expected <10ms)`);
  }

  // 4) 125 KB unclosed <![CDATA[ torture inside <image:title> (<10ms)
  {
    t.mock.method(globalThis, 'fetch', async (url) => {
      const u = new URL(String(url));
      if (u.hostname.includes('economie.gouv.fr') || u.hostname.includes('saferproducts.gov')) return Response.json([]);
      if (u.pathname === '/sitemap.xml') return new Response(cdataTorture, { status: 200 });
      return new Response('', { status: 404 });
    });
    const t0 = performance.now();
    const r = await scanShopifyStore('redos-cdata.example');
    const dt = performance.now() - t0;
    assert.equal(r.catalog_source, 'sitemap_products_xml');
    assert.equal(r.products_scanned, 1);
    assert.ok(dt < 10, `125 KB unclosed CDATA torture took ${dt.toFixed(2)}ms (expected <10ms)`);
  }

  // 5) Turkish capital dotted İ (\u0130, expands on .toLowerCase()) before uppercase <URL>/<IMAGE:TITLE> preserves exact slices
  {
    const unicodeXml = '<!-- \u0130\u0130\u0130 --><URLSET><URL><LOC>https://istanbul.example/products/tea-pot</LOC><IMAGE:TITLE>Copper Tea Pot</IMAGE:TITLE></URL></URLSET>';
    t.mock.method(globalThis, 'fetch', async (url) => {
      const u = new URL(String(url));
      if (u.hostname.includes('economie.gouv.fr') || u.hostname.includes('saferproducts.gov')) return Response.json([]);
      if (u.pathname === '/sitemap.xml') return new Response(unicodeXml, { status: 200 });
      return new Response('', { status: 404 });
    });
    const r = await scanShopifyStore('istanbul.example');
    assert.equal(r.catalog_source, 'sitemap_products_xml');
    assert.equal(r.products_scanned, 1);
    assert.equal(r.product_checks[0].title, 'Copper Tea Pot');
  }
});

test('v1.8.12 P0: lazy UI import — JSON/API/discovery routes never load app_view.js until an HTML route is requested', () => {
  const probeScript = `
    import { register } from 'node:module';
    import { MessageChannel } from 'node:worker_threads';
    const { port1, port2 } = new MessageChannel();
    const loadedUi = [];
    port1.on('message', (u) => loadedUi.push(u));
    port1.unref();
    register('data:text/javascript,' + encodeURIComponent(\`
      let port;
      export function initialize(p) { port = p; }
      export async function load(url, context, nextLoad) {
        if (/\\\\/src\\\\/(?:app_view|app_client|app_style|merchant_csv)\\\\.js(?:\\\\?|$)/.test(url)) {
          port.postMessage(url.split('/').pop());
        }
        return nextLoad(url, context);
      }
    \`), { data: port2, transferList: [port2] });

    globalThis.fetch = async (url) => {
      const s = String(url);
      if (s.includes('economie.gouv.fr')) return Response.json({ results: [{ numero_fiche: 'F1', gtin: '3760123456789', libelle: 'Mug' }] });
      if (s.includes('saferproducts.gov')) return Response.json([]);
      if (s.includes('/products.json')) return Response.json({ products: [{ id: 1, handle: 'mug', title: 'Mug', variants: [] }] });
      return new Response('', { status: 404 });
    };

    const { default: w } = await import('./src/index.js');
    for (const p of ['/health', '/llms.txt', '/.well-known/ucp', '/api/recall-snapshot', '/api/scan?shop=lazy-probe.example']) {
      const r = await w.fetch(new Request('https://app.eurocompliancestudio.com' + p), {}, { waitUntil() {} });
      if (r.status !== 200) throw new Error('Unexpected status ' + r.status + ' on ' + p);
    }
    await new Promise((r) => setTimeout(r, 25));
    const beforeHtml = [...loadedUi];

    const htmlRes = await w.fetch(new Request('https://app.eurocompliancestudio.com/'), {}, {});
    const html = await htmlRes.text();
    await new Promise((r) => setTimeout(r, 25));
    const afterHtml = [...loadedUi];
    console.log(JSON.stringify({
      beforeHtml,
      afterHtml,
      hasHtml: html.includes('GEO &amp; Recall Shield') && html.includes('class="art"') && html.includes('csvMatcher'),
    }));
  `;
  const out = execFileSync(process.execPath, ['--input-type=module', '-e', probeScript], {
    cwd: process.cwd(),
    encoding: 'utf8',
  }).trim();
  const parsed = JSON.parse(out);
  assert.deepEqual(parsed.beforeHtml, [], `Expected 0 UI module loads on API/discovery routes, got: ${JSON.stringify(parsed.beforeHtml)}`);
  assert.ok(parsed.afterHtml.includes('app_view.js'), `Expected app_view.js to load on HTML route, got: ${JSON.stringify(parsed.afterHtml)}`);
  assert.equal(parsed.hasHtml, true, 'HTML route must still render complete UI with art and csvMatcher');
});

test('v1.8.12 P1: RappelConso &select projection and CPSC 45d initial -> 180d fallback only when <15 usable records', async (t) => {
  const now = Date.parse('2026-12-26T12:00:00Z');
  t.mock.method(Date, 'now', () => now);
  const makeCpscRow = (id, ageDays, upc = '012345678905', mfg = 'Valid Brand') => ({
    RecallID: id,
    RecallNumber: `26-${id}`,
    RecallDate: new Date(now - ageDays * 86_400_000).toISOString(),
    Title: `Item ${id}`,
    URL: `https://www.cpsc.gov/Recalls/${id}`,
    ProductUPCs: upc ? [{ UPC: upc }] : [],
    Products: [{ Name: `Item ${id}` }],
    Manufacturers: mfg ? [{ Name: mfg }] : [],
  });

  // 1) >=15 usable records in 45d -> ONLY 1 CPSC fetch (45d) + RappelConso uses &select=...
  {
    const seenUrls = [];
    const frRows = [{
      numero_fiche: 'FR-1', gtin: '3760123456789', identification_produits: ['3760123456789$LOT1'],
      marque_produit: 'Atelier', libelle: 'Mug', lien_vers_la_fiche_rappel: 'https://rappel.conso.gouv.fr/1', date_publication: '2026-12-25',
    }];
    const us45 = Array.from({ length: 16 }, (_, i) => makeCpscRow(100 + i, i + 1));
    t.mock.method(globalThis, 'fetch', async (url) => {
      const s = String(url);
      seenUrls.push(s);
      if (s.includes('economie.gouv.fr')) return Response.json({ results: frRows });
      if (s.includes('saferproducts.gov')) return Response.json(us45);
      return new Response('', { status: 404 });
    });
    const mod = await import('./src/recall_feeds.js?v1812-45d-hit');
    const snap = await mod.recallSnapshot();
    const frUrl = seenUrls.find((u) => u.includes('economie.gouv.fr'));
    const cpscUrls = seenUrls.filter((u) => u.includes('saferproducts.gov'));
    assert.ok(
      frUrl.includes('&select=identification_produits,numero_fiche,marque_produit,libelle,lien_vers_la_fiche_rappel,date_publication'),
      `RappelConso URL must include valid &select projection without gtin, got: ${frUrl}`,
    );
    assert.equal(frUrl.includes('select=gtin'), false, `RappelConso URL must NEVER request non-existent gtin column, got: ${frUrl}`);
    assert.equal(cpscUrls.length, 1, `Expected 1 CPSC fetch when 45d returns >=15 usable records, got ${cpscUrls.length}`);
    assert.ok(cpscUrls[0].includes('RecallDateStart=2026-11-11&RecallDateEnd=2026-12-26'), `Expected 45d start 2026-11-11, got: ${cpscUrls[0]}`);
    assert.equal(snap.sources[1].available, true);
    assert.equal(snap.sources[1].notices, 15);
  }

  // 2) <15 usable records in 45d (14 usable + 3 unusable "Unknown" rows) -> automatically falls back to 180d
  {
    const cpscUrls = [];
    const us45Sparse = [
      ...Array.from({ length: 14 }, (_, i) => makeCpscRow(200 + i, i + 1)),
      makeCpscRow(901, 2, '', 'Unknown'),
      makeCpscRow(902, 3, '', 'Generic'),
      makeCpscRow(903, 4, '', 'None'),
    ];
    const us180Full = [
      ...us45Sparse,
      makeCpscRow(300, 60),
      makeCpscRow(301, 120),
    ];
    t.mock.method(globalThis, 'fetch', async (url) => {
      const s = String(url);
      if (s.includes('economie.gouv.fr')) return Response.json({ results: [] });
      if (s.includes('saferproducts.gov')) {
        cpscUrls.push(s);
        return Response.json(s.includes('RecallDateStart=2026-11-11') ? us45Sparse : us180Full);
      }
      return new Response('', { status: 404 });
    });
    const mod = await import('./src/recall_feeds.js?v1812-180d-fallback');
    const snap = await mod.recallSnapshot();
    assert.equal(cpscUrls.length, 2, 'Expected 2 CPSC fetches (45d then 180d fallback)');
    assert.ok(cpscUrls[0].includes('RecallDateStart=2026-11-11&RecallDateEnd=2026-12-26'));
    assert.ok(cpscUrls[1].includes('RecallDateStart=2026-06-29&RecallDateEnd=2026-12-26'));
    assert.equal(snap.sources[1].available, true);
    assert.equal(snap.sources[1].notices, 15);
    assert.ok(snap.records.some((r) => r.reference === '26-300'), 'Must include 60-day-old record from 180d fallback');
  }

  // 3) 45d returns 5 valid records and 180d fallback fails 503 -> preserves the 5 valid 45d records
  {
    const origSetTimeout = globalThis.setTimeout;
    t.mock.method(globalThis, 'setTimeout', (fn) => origSetTimeout(fn, 0));
    t.mock.method(console, 'error', () => {});
    t.mock.method(globalThis, 'fetch', async (url) => {
      const s = String(url);
      if (s.includes('economie.gouv.fr')) return Response.json({ results: [] });
      if (s.includes('RecallDateStart=2026-11-11')) {
        return Response.json(Array.from({ length: 5 }, (_, i) => makeCpscRow(400 + i, i + 1)));
      }
      return new Response('', { status: 503 });
    });
    const mod = await import('./src/recall_feeds.js?v1812-45d-keep-on-fb-err');
    const snap = await mod.recallSnapshot();
    assert.equal(snap.sources[1].available, true);
    assert.equal(snap.sources[1].notices, 5);
  }
});

test('v1.8.12 P1: ASCII fast-path normalizeBrand matches Unicode NFKD slow-path identically across all ASCII, Unicode, and fuzz inputs', () => {
  const matcher = createRecallMatcher();
  const slowNormalize = (v) => String(v ?? '').normalize('NFKD').replace(/\p{M}/gu, '').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
  const cases = [
    '', null, undefined, '   ', 'ABC-123', 'North_Trail!!', 'Hello, World! (2026)',
    'Café bleu — Pro™', 'naïve® façade', 'ﬁle ² ½', 'İSTANBUL', 'Москва 2026', '東京-Shop',
    'tab\there\nnewline\r\x00null\x7fdel',
  ];
  for (let cp = 0; cp < 128; cp++) {
    const ch = String.fromCharCode(cp);
    cases.push(ch, `A${ch}B`, `${ch}${ch}`);
  }
  const rng = mulberry32(0x181201);
  const asciiPool = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -_./!@#$%^&*()[]{}|;:\'",.<>?`~';
  const uniPool = asciiPool + 'éèêëàâäçñüöÉÜÑ®™—–\t\n';
  for (let i = 0; i < 500; i++) {
    const pool = i < 300 ? asciiPool : uniPool;
    const len = Math.floor(rng() * 32);
    let s = '';
    for (let j = 0; j < len; j++) s += pool[Math.floor(rng() * pool.length)];
    cases.push(s);
  }
  for (const input of cases) {
    assert.equal(matcher.normalizeBrand(input), slowNormalize(input), `Parity mismatch on ${JSON.stringify(input)}`);
  }
});

test('v1.8.12 P1: public /api/scan L1+L2 cache (180s) with X-Ultrathink-Cache HIT|MISS and strict auth/cursor/degraded/CORS isolation', async (t) => {
  const origCaches = globalThis.caches;
  const cacheStore = new Map();
  globalThis.caches = {
    default: {
      async match(req) { const r = cacheStore.get(req.url); return r ? r.clone() : undefined; },
      async put(req, resp) { cacheStore.set(req.url, resp.clone()); },
    },
  };
  let now = Date.now() + 3_600_000;
  t.mock.method(Date, 'now', () => now);
  const secret = 'scan-cache-secret-2026';
  const env = { SHOPIFY_API_SECRET: secret };
  const todayIso = new Date(now).toISOString();

  try {
    let storefrontHits = 0;
    let adminHits = 0;
    const healthyRecallMock = (s) => {
      if (s.includes('economie.gouv.fr')) {
        return Response.json({ results: [{ numero_fiche: 'F1', gtin: '3760123456789', libelle: 'Mug' }] });
      }
      if (s.includes('saferproducts.gov')) {
        return Response.json(Array.from({ length: 15 }, (_, i) => ({
          RecallID: 700 + i, RecallNumber: `26-${700 + i}`, RecallDate: todayIso,
          Title: `US ${i}`, ProductUPCs: [{ UPC: '012345678905' }], Products: [], Manufacturers: [],
        })));
      }
      return null;
    };

    t.mock.method(globalThis, 'fetch', async (url, init) => {
      const s = String(url);
      const rMock = healthyRecallMock(s);
      if (rMock) return rMock;
      if (s.includes('/admin/api/') && s.endsWith('/graphql.json')) {
        adminHits++;
        const payload = JSON.parse(init.body);
        if (payload.query.includes('ActiveAppSubscriptions')) {
          return Response.json({ data: { currentAppInstallation: { activeSubscriptions: [{ name: 'Pro', status: 'ACTIVE' }] } } });
        }
        return Response.json({
          data: {
            shop: { currencyCode: 'USD' },
            products: {
              pageInfo: { hasNextPage: false, endCursor: null },
              edges: [{
                node: {
                  id: 'gid://shopify/Product/99', handle: 'admin-secret-item', title: 'Admin Secret Item',
                  vendor: 'AdminVendor', status: 'ACTIVE', onlineStoreUrl: 'https://cache-iso.myshopify.com/products/admin-secret-item',
                  variants: { pageInfo: { hasNextPage: false }, edges: [{ node: { price: '99.00', sku: 'ADM-1', barcode: '0123456789012', availableForSale: true } }] },
                },
              }],
            },
          },
        });
      }
      if (s.includes('/products.json')) {
        storefrontHits++;
        return Response.json({ products: [{ id: 1, handle: 'public-mug', title: 'Public Mug', vendor: 'Pub', variants: [] }] });
      }
      if (s.endsWith('/llms.txt')) return new Response('# Store\n- Public Mug\n', { status: 200 });
      if (s.endsWith('/.well-known/ucp')) return Response.json({ ucp: { version: '2026-08-25' } });
      return new Response('', { status: 404 });
    });

    // 1) First public scan -> MISS, populates L1 + L2
    const waitPromises = [];
    const ctx = { waitUntil: (p) => waitPromises.push(p) };
    const r1 = await worker.fetch(new Request('https://app.eurocompliancestudio.com/api/scan?shop=cache-iso.myshopify.com', {
      headers: { origin: 'https://app.eurocompliancestudio.com' },
    }), env, ctx);
    assert.equal(r1.status, 200);
    assert.equal(r1.headers.get('x-ultrathink-cache'), 'MISS');
    assert.equal(r1.headers.get('access-control-allow-origin'), 'https://app.eurocompliancestudio.com');
    const b1 = await r1.json();
    assert.equal(b1.products_scanned, 1);
    assert.equal(b1.product_checks[0].title, 'Public Mug');
    await Promise.all(waitPromises);
    assert.equal(storefrontHits, 1);
    assert.ok(cacheStore.has('https://app.eurocompliancestudio.com/__edge_cache/public-scan-v1/cache-iso.myshopify.com'));

    // 2) Second public scan (different case/scheme + untrusted Origin) -> L1 HIT, 0 new storefront fetches, no CORS bleed
    const r2 = await worker.fetch(new Request('https://app.eurocompliancestudio.com/api/scan?shop=HTTPS://CACHE-ISO.MYSHOPIFY.COM/', {
      headers: { origin: 'https://untrusted.example' },
    }), env, ctx);
    assert.equal(r2.status, 200);
    assert.equal(r2.headers.get('x-ultrathink-cache'), 'HIT');
    assert.equal(r2.headers.get('access-control-allow-origin'), null, 'Cached response must not leak prior Origin ACAO');
    assert.equal(storefrontHits, 1);

    // 3) Authenticated merchant scan for SAME shop bypasses public cache, executes Admin GraphQL, and NEVER overwrites public cache
    const sealed = await sealTokenCookie({
      shop: 'cache-iso.myshopify.com', accessToken: 'shpat_secret',
      iat: Math.floor(now / 1000), exp: Math.floor(now / 1000) + 600,
    }, secret);
    const authRes = await worker.fetch(new Request('https://app.eurocompliancestudio.com/api/scan?shop=cache-iso.myshopify.com', {
      headers: { cookie: `ut_shopify_sess=${encodeURIComponent(sealed)}` },
    }), env, ctx);
    assert.equal(authRes.status, 200);
    assert.equal(authRes.headers.get('x-ultrathink-cache'), 'MISS');
    const authBody = await authRes.json();
    assert.equal(authBody.authenticated_admin, true);
    assert.equal(authBody.product_checks[0].title, 'Admin Secret Item');
    assert.equal(adminHits, 1);

    // Verify public cache still holds Public Mug (zero Admin data leakage)
    const rPubCheck = await worker.fetch(new Request('https://app.eurocompliancestudio.com/api/scan?shop=cache-iso.myshopify.com'), env, ctx);
    assert.equal(rPubCheck.headers.get('x-ultrathink-cache'), 'HIT');
    const pubCheckBody = await rPubCheck.json();
    assert.equal(pubCheckBody.authenticated_admin, false);
    assert.equal(pubCheckBody.product_checks[0].title, 'Public Mug');

    // 3b) Unauthenticated `after` cursor never hits warm public cache (401), and Pro `after` cursor scan always MISSes cache
    const unauthCursor = await worker.fetch(new Request('https://app.eurocompliancestudio.com/api/scan?shop=cache-iso.myshopify.com&after=eyJwIjoyfQ'), env, ctx);
    assert.equal(unauthCursor.status, 401);
    const proCursor = await worker.fetch(new Request('https://app.eurocompliancestudio.com/api/scan?shop=cache-iso.myshopify.com&after=eyJwIjoyfQ', {
      headers: { cookie: `ut_shopify_sess=${encodeURIComponent(sealed)}` },
    }), env, ctx);
    assert.equal(proCursor.status, 200);
    assert.equal(proCursor.headers.get('x-ultrathink-cache'), 'MISS');
    const proCursorBody = await proCursor.json();
    assert.equal(proCursorBody.authenticated_admin, true);

    // 4) Cold isolate L2 hit (fresh module instance -> empty L1, reads L2 caches.default)
    const { default: coldWorker } = await import('./src/index.js?cold-l2-scan');
    const rL2 = await coldWorker.fetch(new Request('https://app.eurocompliancestudio.com/api/scan?shop=cache-iso.myshopify.com'), env, ctx);
    assert.equal(rL2.status, 200);
    assert.equal(rL2.headers.get('x-ultrathink-cache'), 'HIT');
    assert.equal(storefrontHits, 1, 'Cold isolate must serve from L2 caches.default without hitting storefront');

    // 5) Authenticated scan on uncached shop NEVER populates public L1 or L2
    const sealed2 = await sealTokenCookie({
      shop: 'admin-only.myshopify.com', accessToken: 'shpat_secret2',
      iat: Math.floor(now / 1000), exp: Math.floor(now / 1000) + 600,
    }, secret);
    const authOnly = await worker.fetch(new Request('https://app.eurocompliancestudio.com/api/scan?shop=admin-only.myshopify.com', {
      headers: { cookie: `ut_shopify_sess=${encodeURIComponent(sealed2)}` },
    }), env, ctx);
    assert.equal(authOnly.status, 200);
    assert.equal(authOnly.headers.get('x-ultrathink-cache'), 'MISS');
    assert.equal(cacheStore.has('https://app.eurocompliancestudio.com/__edge_cache/public-scan-v1/admin-only.myshopify.com'), false);

    // 6) TTL expiry after 180s -> MISS and re-fetches storefront
    now += 181_000;
    const rExp = await worker.fetch(new Request('https://app.eurocompliancestudio.com/api/scan?shop=cache-iso.myshopify.com'), env, ctx);
    assert.equal(rExp.status, 200);
    assert.equal(rExp.headers.get('x-ultrathink-cache'), 'MISS');
    assert.equal(storefrontHits, 2);

    // 7) Degraded / 503 responses are NEVER cached (advance past stale-if-error window so recall feeds truly fail)
    now += 4_000_000;
    let failHits = 0;
    t.mock.method(console, 'error', () => {});
    t.mock.method(globalThis, 'fetch', async (url) => {
      const s = String(url);
      if (s.includes('economie.gouv.fr') || s.includes('saferproducts.gov')) return new Response('', { status: 503 });
      if (s.includes('down-shop.example/products.json')) { failHits++; return new Response('', { status: 503 }); }
      if (s.includes('degraded-recall.example/products.json')) {
        failHits++;
        return Response.json({ products: [{ id: 1, handle: 'mug', title: 'Mug', variants: [] }] });
      }
      return new Response('', { status: 404 });
    });
    const d1 = await worker.fetch(new Request('https://app.eurocompliancestudio.com/api/scan?shop=down-shop.example'), env, ctx);
    const d2 = await worker.fetch(new Request('https://app.eurocompliancestudio.com/api/scan?shop=down-shop.example'), env, ctx);
    assert.equal(d1.status, 503);
    assert.equal(d2.status, 503);
    assert.equal(d1.headers.get('x-ultrathink-cache'), 'MISS');
    assert.equal(d2.headers.get('x-ultrathink-cache'), 'MISS');
    assert.equal(cacheStore.has('https://app.eurocompliancestudio.com/__edge_cache/public-scan-v1/down-shop.example'), false);

    const deg1 = await worker.fetch(new Request('https://app.eurocompliancestudio.com/api/scan?shop=degraded-recall.example'), env, ctx);
    assert.equal(deg1.status, 200);
    assert.equal(deg1.headers.get('x-ultrathink-cache'), 'MISS');
    const degBody = await deg1.json();
    assert.equal(degBody.recall_sources.some((s) => s.available !== true || s.degraded === true), true, 'Recall feeds must actually be degraded in this probe');
    assert.equal(cacheStore.has('https://app.eurocompliancestudio.com/__edge_cache/public-scan-v1/degraded-recall.example'), false);
    assert.equal(failHits, 3);
  } finally {
    globalThis.caches = origCaches;
  }
});

test('v1.8.12 P1: security hardening — non-standard ports, rbndr.us, .myshopify.com redirect path/query pivots, proxy body timeout, and live-canary degraded gate', async (t) => {
  // 1) sanitizeStoreDomain rejects non-standard ports, empty colon, credentials, non-HTTP(S), and rbndr.us / *.rbndr.us
  for (const bad of [
    'http://example.com:8080/',
    'https://example.com:80/',
    'http://example.com:443/',
    'https://example.com:8443/',
    'example.com:8080',
    'example.com:80',
    'example.com:',
    'https://example.com:/',
    'ftp://example.com/',
    'https://user:pass@example.com/',
    'rbndr.us',
    '7f000001.c0a80001.rbndr.us',
    'rebind.rbndr.us',
  ]) {
    assert.throws(() => sanitizeStoreDomain(bad), /Invalid public Shopify store domain/, `Expected reject for ${bad}`);
  }
  for (const [good, expected] of [
    ['example.com', 'example.com'],
    ['https://example.com/', 'example.com'],
    ['http://example.com/', 'example.com'],
    ['https://example.com:443/', 'example.com'],
    ['http://example.com:80/', 'example.com'],
    ['https://Example.COM/shop?x=1', 'example.com'],
  ]) {
    assert.equal(sanitizeStoreDomain(good), expected, `Expected accept for ${good}`);
  }

  // 2) .myshopify.com redirect path/query pivot rejection (and positive locale-prefixed sitemap control)
  const blockedPivots = [
    ['/products.json', 'https://victim.myshopify.com/admin/anything'],
    ['/products.json', 'https://victim.myshopify.com/cart/add?id=123'],
    ['/products.json', 'https://victim.myshopify.com/password'],
    ['/products.json', 'https://victim.myshopify.com/products.json?evil=1'],
    ['/sitemap.xml', 'https://victim.myshopify.com/admin/sitemap.xml'],
    ['/sitemap.xml', 'https://victim.myshopify.com/sitemap.xml?token=leak'],
  ];
  for (const [entryPath, badLocation] of blockedPivots) {
    let victimFetched = false;
    t.mock.method(globalThis, 'fetch', async (url) => {
      const u = new URL(String(url));
      if (u.hostname === 'victim.myshopify.com') { victimFetched = true; return Response.json({ products: [{ id: 1, handle: 'x', title: 'X', variants: [] }] }); }
      if (entryPath === '/sitemap.xml' && u.pathname === '/products.json') return new Response('', { status: 404 });
      if (u.hostname === 'pivot-src.example' && u.pathname === entryPath) {
        return new Response(null, { status: 302, headers: { location: badLocation } });
      }
      return new Response('', { status: 404 });
    });
    const r = await scanShopifyStore('pivot-src.example');
    assert.equal(r.catalog_source, 'none', `Pivot ${entryPath} -> ${badLocation} must fail closed`);
    assert.equal(victimFetched, false, `Must never fetch pivoted endpoint ${badLocation}`);
  }

  // /llms.txt and /.well-known/ucp path/query pivots -> unavailable (0 fetch to victim)
  for (const [checkPath, badLocation, field] of [
    ['/llms.txt', 'https://victim.myshopify.com/robots.txt', 'llms_status'],
    ['/llms.txt', 'https://victim.myshopify.com/llms.txt?pivot=1', 'llms_status'],
    ['/.well-known/ucp', 'https://victim.myshopify.com/products.json', 'ucp_status'],
    ['/.well-known/ucp', 'https://victim.myshopify.com/.well-known/ucp?pivot=1', 'ucp_status'],
  ]) {
    let victimFetched = false;
    t.mock.method(globalThis, 'fetch', async (url) => {
      const u = new URL(String(url));
      if (u.hostname.includes('economie.gouv.fr') || u.hostname.includes('saferproducts.gov')) return Response.json([]);
      if (u.hostname === 'victim.myshopify.com') { victimFetched = true; return new Response('# Leaked\n', { status: 200 }); }
      if (u.pathname === '/products.json') return Response.json({ products: [{ id: 1, handle: 'mug', title: 'Mug', variants: [] }] });
      if (u.pathname === checkPath) return new Response(null, { status: 302, headers: { location: badLocation } });
      return new Response('', { status: 404 });
    });
    const r = await scanShopifyStore('pivot-meta.example');
    assert.equal(r[field], 'unavailable', `Meta pivot ${checkPath} -> ${badLocation} must be rejected`);
    assert.equal(victimFetched, false, `Must never fetch pivoted meta endpoint ${badLocation}`);
  }

  // Positive control: .myshopify.com -> custom domain locale-prefixed /fr/sitemap.xml is ALLOWED
  {
    t.mock.method(globalThis, 'fetch', async (url) => {
      const u = new URL(String(url));
      if (u.hostname.includes('economie.gouv.fr') || u.hostname.includes('saferproducts.gov')) return Response.json([]);
      if (u.pathname === '/products.json') return new Response('', { status: 404 });
      if (u.hostname === 'locale-shop.myshopify.com' && u.pathname === '/sitemap.xml') {
        return new Response(null, { status: 301, headers: { location: 'https://locale-shop.example/fr/sitemap.xml' } });
      }
      if (u.hostname === 'locale-shop.example' && u.pathname === '/fr/sitemap.xml') {
        return new Response('<urlset><url><loc>https://locale-shop.example/products/tasse</loc><image:title>Tasse</image:title></url></urlset>', { status: 200 });
      }
      return new Response('', { status: 404 });
    });
    const r = await scanShopifyStore('locale-shop.myshopify.com');
    assert.equal(r.catalog_source, 'sitemap_products_xml');
    assert.equal(r.products_scanned, 1);
    assert.equal(r.product_checks[0].title, 'Tasse');
  }

  // 3) proxyStaticAsset body stream timeout aborts controller & cancels stalled body when warmColdRange === false
  {
    const origSetTimeout = globalThis.setTimeout;
    t.mock.method(globalThis, 'setTimeout', (fn, ms, ...args) => (ms === 30000 ? origSetTimeout(fn, 15, ...args) : origSetTimeout(fn, ms, ...args)));
    let upstreamSignal = null;
    let streamCanceled = false;
    t.mock.method(globalThis, 'fetch', async (_url, opts) => {
      upstreamSignal = opts.signal;
      const stalledStream = new ReadableStream({
        pull() { return new Promise(() => {}); }, // stalls forever
        cancel() { streamCanceled = true; },
      });
      return new Response(stalledStream, { status: 200, headers: { 'content-type': 'video/mp4' } });
    });
    const res = await worker.fetch(new Request('https://app.eurocompliancestudio.com/demo.mp4'), {}, {});
    assert.equal(res.status, 200);
    await assert.rejects(() => res.text(), /Upstream asset stream timed out/);
    assert.equal(upstreamSignal.aborted, true, 'AbortController must abort on stalled body timeout');
    assert.equal(streamCanceled, true, 'Stalled upstream stream must be canceled on body timeout');
  }

  // 4) live-canary.yml snapshot gate fails explicitly on degraded === true or unavailable FR/US sources
  {
    const yml = fs.readFileSync(new URL('./.github/workflows/live-canary.yml', import.meta.url), 'utf8');
    const m = yml.match(/node -e "([^"]+)" "\$SNAP"/);
    assert.ok(m, 'live-canary.yml must contain $SNAP verification script');
    const script = m[1];
    const runGate = (payload) => {
      try {
        execFileSync(process.execPath, ['-e', script, JSON.stringify(payload)], { stdio: 'pipe' });
        return 0;
      } catch (err) {
        return err.status || 1;
      }
    };
    assert.equal(runGate({
      degraded: false,
      records: [{ source: 'FR_RAPPELCONSO' }],
      sources: [
        { source: 'FR_RAPPELCONSO', available: true, notices: 25 },
        { source: 'US_CPSC', available: true, notices: 15 },
      ],
    }), 0, 'Healthy snapshot must pass live-canary gate');
    assert.notEqual(runGate({
      degraded: true,
      records: [{ source: 'FR_RAPPELCONSO' }],
      sources: [
        { source: 'FR_RAPPELCONSO', available: true, notices: 25 },
        { source: 'US_CPSC', available: true, notices: 15 },
      ],
    }), 0, 'degraded: true must fail live-canary gate');
    assert.notEqual(runGate({
      degraded: false,
      records: [{ source: 'FR_RAPPELCONSO' }],
      sources: [
        { source: 'FR_RAPPELCONSO', available: true, notices: 25 },
        { source: 'US_CPSC', available: false, notices: 0 },
      ],
    }), 0, 'US_CPSC available !== true must fail live-canary gate');
    assert.notEqual(runGate({
      degraded: false,
      records: [{ source: 'US_CPSC' }],
      sources: [
        { source: 'FR_RAPPELCONSO', available: false, notices: 0 },
        { source: 'US_CPSC', available: true, notices: 15 },
      ],
    }), 0, 'FR_RAPPELCONSO available !== true must fail live-canary gate');
  }
});

test('v1.8.12 Scout 2 hardening: XML attributes/comments O(n), pinned .myshopify.com redirects, strict Content-Length, JWT duplicate keys, L1 cache byte budget, and strict Retry-After', async (t) => {
  // 1) [P1] Sitemap XML parser: attributes + whitespace + quote-aware '>' + XML comments (incl. <!-->/<!--->/unclosed) + CDATA preservation + strict O(n)
  {
    const attrSitemapIndex = [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
      '  <!-- <sitemap><loc>https://xml-hardened.example/sitemap_products_99.xml</loc></sitemap> -->',
      '  <!--><!---><sitemap xml:lang="en" data-gt="1>0">',
      '    <loc xml:space="preserve" data-q=\'a>b\'>https://xml-hardened.example/sitemap_products_1.xml</loc>',
      '  </sitemap >',
      '</sitemapindex>',
    ].join('\n');
    const attrProductSitemap = [
      '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:image="http://www.google.com/schemas/sitemap-image/1.1">',
      '  <!-- <url><loc>https://xml-hardened.example/products/commented-ghost</loc><image:title>Ghost</image:title></url> -->',
      '  <!--><url/>',
      '  <url attr="self" />',
      '  <urls><loc>https://xml-hardened.example/products/wrong-tag</loc></urls>',
      '  <!---><url xml:lang="en" data-expr="x>y">',
      '    <location>https://xml-hardened.example/products/wrong-loc</location>',
      '    <!-- <loc>https://xml-hardened.example/products/commented-loc</loc> -->',
      '    <loc xml:space="preserve">https://xml-hardened.example/products/artisan-mug</loc>',
      '    <image:title xml:lang="en" data-tip="a>b"><![CDATA[Artisan <!-- keep --> Mug]]></image:title >',
      '  </url >',
      '  <!-- <url><loc>https://xml-hardened.example/products/unclosed-comment-ghost</loc><image:title>Unclosed</image:title></url>',
    ].join('\n');
    const fetchedPaths = [];
    t.mock.method(globalThis, 'fetch', async (url) => {
      const u = new URL(String(url));
      if (u.hostname.includes('economie.gouv.fr') || u.hostname.includes('saferproducts.gov')) return Response.json([]);
      fetchedPaths.push(u.pathname);
      if (u.pathname === '/products.json') return new Response('', { status: 404 });
      if (u.pathname === '/sitemap.xml') return new Response(attrSitemapIndex, { status: 200 });
      if (u.pathname === '/sitemap_products_1.xml') return new Response(attrProductSitemap, { status: 200 });
      return new Response('', { status: 404 });
    });
    const r = await scanShopifyStore('xml-hardened.example');
    assert.equal(r.catalog_source, 'sitemap_products_xml');
    assert.equal(r.products_scanned, 1, 'Commented, self-closing, wrong-tag, and unclosed-comment URLs must be ignored');
    assert.equal(r.product_checks[0].title, 'Artisan <!-- keep --> Mug');
    assert.ok(fetchedPaths.includes('/sitemap_products_1.xml'));
    assert.ok(!fetchedPaths.includes('/sitemap_products_99.xml'), 'Commented-out sitemap index entry must never be fetched');
  }

  // Adversarial O(n) torture on unclosed attribute tags, unclosed quotes, and repeated <!--> / <!--
  {
    const tortures = [
      '<url '.repeat(25_000),
      '<url a="'.repeat(15_000),
      '<!-->'.repeat(25_000) + '<url><loc>https://torture-xml.example/products/ok</loc></url>',
      '<!--'.repeat(30_000),
    ];
    for (const payload of tortures) {
      t.mock.method(globalThis, 'fetch', async (url) => {
        const u = new URL(String(url));
        if (u.hostname.includes('economie.gouv.fr') || u.hostname.includes('saferproducts.gov')) return Response.json([]);
        if (u.pathname === '/sitemap.xml') return new Response(payload, { status: 200 });
        return new Response('', { status: 404 });
      });
      const t0 = performance.now();
      const r = await scanShopifyStore('torture-xml.example');
      const dt = performance.now() - t0;
      assert.ok(dt < 80, `Adversarial XML torture took ${dt.toFixed(2)}ms (expected <80ms; O(n^2) takes >1500ms)`);
      if (payload.includes('/products/ok')) {
        assert.equal(r.products_scanned, 1);
      } else {
        assert.equal(r.catalog_source, 'none');
      }
    }
  }

  // 2) [P1] Pinned .myshopify.com & custom domain redirect scope
  {
    const blockedChains = [
      // shopA.myshopify.com -> shopB.myshopify.com (cross-store myshopify hop)
      {
        start: 'shop-a.myshopify.com',
        hops: { 'shop-a.myshopify.com': 'https://shop-b.myshopify.com/products.json?limit=25' },
        forbiddenHost: 'shop-b.myshopify.com',
      },
      // shopA.myshopify.com -> brand.example -> victim.example (custom domain pivot)
      {
        start: 'shop-a.myshopify.com',
        hops: {
          'shop-a.myshopify.com': 'https://brand-a.example/products.json?limit=25',
          'brand-a.example': 'https://victim-b.example/products.json?limit=25',
        },
        forbiddenHost: 'victim-b.example',
      },
      // shopA.myshopify.com -> brand.example -> shopB.myshopify.com (2-hop cross-myshopify pivot)
      {
        start: 'shop-a.myshopify.com',
        hops: {
          'shop-a.myshopify.com': 'https://brand-a.example/products.json?limit=25',
          'brand-a.example': 'https://shop-b.myshopify.com/products.json?limit=25',
        },
        forbiddenHost: 'shop-b.myshopify.com',
      },
      // brand.example -> shopA.myshopify.com -> shopB.myshopify.com (myshopify pinned on hop 1)
      {
        start: 'brand-a.example',
        hops: {
          'brand-a.example': 'https://shop-a.myshopify.com/products.json?limit=25',
          'shop-a.myshopify.com': 'https://shop-b.myshopify.com/products.json?limit=25',
        },
        forbiddenHost: 'shop-b.myshopify.com',
      },
      // shopA.myshopify.com -> www.shop-a.myshopify.com (invalid myshopify subdomain)
      {
        start: 'shop-a.myshopify.com',
        hops: { 'shop-a.myshopify.com': 'https://www.shop-a.myshopify.com/products.json?limit=25' },
        forbiddenHost: 'www.shop-a.myshopify.com',
      },
    ];
    for (const chain of blockedChains) {
      let hitForbidden = false;
      t.mock.method(globalThis, 'fetch', async (url) => {
        const u = new URL(String(url));
        if (u.hostname === chain.forbiddenHost) {
          hitForbidden = true;
          return Response.json({ products: [{ id: 1, handle: 'leaked', title: 'Leaked', variants: [] }] });
        }
        if (chain.hops[u.hostname] && u.pathname === '/products.json') {
          return new Response(null, { status: 302, headers: { location: chain.hops[u.hostname] } });
        }
        return new Response('', { status: 404 });
      });
      const r = await scanShopifyStore(chain.start);
      assert.equal(r.catalog_source, 'none', `Redirect chain from ${chain.start} to ${chain.forbiddenHost} must fail closed`);
      assert.equal(hitForbidden, false, `Must never fetch forbidden redirect target ${chain.forbiddenHost}`);
    }

    // Positive control: shopA.myshopify.com -> brand.example -> www.brand.example is ALLOWED and pins brand.example
    t.mock.method(globalThis, 'fetch', async (url) => {
      const u = new URL(String(url));
      if (u.hostname.includes('economie.gouv.fr') || u.hostname.includes('saferproducts.gov')) return Response.json([]);
      if (u.hostname === 'shop-good.myshopify.com' && u.pathname === '/products.json') {
        return new Response(null, { status: 301, headers: { location: 'https://good-brand.example/products.json?limit=25' } });
      }
      if (u.hostname === 'good-brand.example' && u.pathname === '/products.json') {
        return new Response(null, { status: 301, headers: { location: 'https://www.good-brand.example/products.json?limit=25' } });
      }
      if (u.hostname === 'www.good-brand.example' && u.pathname === '/products.json') {
        return Response.json({ products: [{ id: 1, handle: 'mug', title: 'Good Mug', variants: [] }] });
      }
      return new Response('', { status: 404 });
    });
    const okRedir = await scanShopifyStore('shop-good.myshopify.com');
    assert.equal(okRedir.catalog_source, 'products_json');
    assert.equal(okRedir.products_scanned, 1);
    assert.ok(okRedir.generated_llms_txt.includes('https://www.good-brand.example/products/mug'));
  }

  // 3a) [P2] parseStrictContentLength & readBoundedBytes pre-read and post-read integrity
  {
    const mkHdrs = (cl, ce) => {
      const h = new Headers();
      if (cl !== undefined) h.set('content-length', cl);
      if (ce !== undefined) h.set('content-encoding', ce);
      return h;
    };
    assert.deepEqual(parseStrictContentLength(new Headers()), { present: false, valid: true, value: null });
    assert.deepEqual(parseStrictContentLength(mkHdrs('12')), { present: true, valid: true, value: 12 });
    assert.deepEqual(parseStrictContentLength(mkHdrs('12, 12')), { present: true, valid: true, value: 12 });
    for (const badCl of ['', '0x100', '10, 20', '-5', '10.5', '1e2', '10\u00a0', '12, ', '99999999999999999999999']) {
      assert.equal(parseStrictContentLength(mkHdrs(badCl)).valid, false, `Must reject invalid Content-Length: ${JSON.stringify(badCl)}`);
      const res = await readBoundedBytes({ headers: mkHdrs(badCl), text: async () => 'hello' }, 1024);
      assert.equal(res, null, `readBoundedBytes must reject invalid Content-Length: ${JSON.stringify(badCl)}`);
    }
    // Identical comma-joined with matching uncompressed body succeeds
    const matchStream = new Response('hello world!', { headers: { 'content-length': '12, 12' } });
    const okBuf = await readBoundedBytes(matchStream, 1024);
    assert.equal(okBuf?.byteLength, 12);

    // Post-read mismatch on uncompressed stream -> null
    const shortStream = new ReadableStream({
      start(c) { c.enqueue(new TextEncoder().encode('hi')); c.close(); },
    });
    assert.equal(await readBoundedBytes(new Response(shortStream, { headers: { 'content-length': '10' } }), 1024), null);
    // Post-read mismatch on non-stream fallback with content-encoding: identity -> null
    assert.equal(await readBoundedBytes({ headers: mkHdrs('10', 'identity'), text: async () => 'hi' }, 1024), null);
    // Compressed response (content-encoding: gzip) allows decoded size != wire Content-Length
    const gzipBuf = await readBoundedBytes({ headers: mkHdrs('5', 'gzip'), text: async () => 'decompressed-body' }, 1024);
    assert.equal(gzipBuf?.byteLength, 17);
  }

  // 3b) [P2] verifySessionTokenJwtDetailed rejects duplicate JSON keys in header & payload (plain + unicode-escaped)
  {
    const secret = 'jwt-dup-secret-32-chars-minimum!!';
    const b64uStr = (s) => Buffer.from(s, 'utf8').toString('base64url');
    const signRaw = (hdrJson, payJson) => {
      const data = `${b64uStr(hdrJson)}.${b64uStr(payJson)}`;
      const sig = crypto.createHmac('sha256', secret).update(data).digest('base64url');
      return `${data}.${sig}`;
    };
    const nowSec = Math.floor(Date.now() / 1000);
    const validHdr = '{"alg":"HS256","typ":"JWT"}';
    const validPay = JSON.stringify({
      aud: 'cid-dup',
      dest: 'https://dup-shop.myshopify.com',
      iss: 'https://dup-shop.myshopify.com/admin',
      sub: '1',
      exp: nowSec + 300,
    });
    assert.equal((await verifySessionTokenJwtDetailed(signRaw(validHdr, validPay), 'cid-dup', secret, nowSec)).ok, true);

    const badTokens = [
      signRaw('{"alg":"none","alg":"HS256"}', validPay),
      signRaw('{"alg":"none","\\u0061lg":"HS256"}', validPay),
      signRaw(validHdr, `{"aud":"evil","aud":"cid-dup","dest":"https://dup-shop.myshopify.com","iss":"https://dup-shop.myshopify.com/admin","sub":"1","exp":${nowSec + 300}}`),
      signRaw(validHdr, `{"aud":"evil","\\u0061ud":"cid-dup","dest":"https://dup-shop.myshopify.com","iss":"https://dup-shop.myshopify.com/admin","sub":"1","exp":${nowSec + 300}}`),
      signRaw(validHdr, `{"aud":"cid-dup","dest":"https://dup-shop.myshopify.com","iss":"https://dup-shop.myshopify.com/admin","meta":{"x":1,"x":2},"sub":"1","exp":${nowSec + 300}}`),
    ];
    for (const tok of badTokens) {
      const res = await verifySessionTokenJwtDetailed(tok, 'cid-dup', secret, nowSec);
      assert.equal(res.ok, false, 'Duplicate JSON key JWT must be rejected');
      assert.equal(res.reason, 'duplicate_json_key');
    }
  }

  // 3c) [P2] PUBLIC_SCAN_CACHE enforces 2 MiB byte budget well before 64-entry count limit
  {
    const origCaches = globalThis.caches;
    globalThis.caches = undefined; // isolate L1 memory cache
    const fakeNow = Date.now() + 10_000_000; // bypass any cached recall_feeds snapshot from earlier tests
    t.mock.method(Date, 'now', () => fakeNow);
    try {
      const hits = new Map();
      // 25 products x 25 matching FR recalls -> ~220 KiB+ per scan (> 2 MiB across ~10 shops, far below 64 max entries)
      const bigTitle = 'B'.repeat(500);
      const bigProducts = Array.from({ length: 25 }, (_, i) => ({
        id: i + 1,
        handle: `budget-item-${i}-${'h'.repeat(180)}`,
        title: `BudgetBrand ${bigTitle}`,
        vendor: 'BudgetBrand',
        variants: Array.from({ length: 10 }, (_, j) => ({ barcode: `0000000000${String(i * 10 + j).padStart(3, '0')}` })),
      }));
      const bigRecallRows = Array.from({ length: 25 }, (_, i) => ({
        gtin: '',
        identification_produits: [],
        numero_fiche: `FR-${i}-${'R'.repeat(80)}`,
        marque_produit: 'BudgetBrand',
        libelle: `Budget recall notice ${'X'.repeat(400)}`,
        lien_vers_la_fiche_rappel: `https://rappel.conso.gouv.fr/fiche-rappel/${i}`,
        date_publication: '2026-12-20',
      }));
      t.mock.method(globalThis, 'fetch', async (url) => {
        const u = new URL(String(url));
        if (u.hostname.includes('economie.gouv.fr')) return Response.json({ total_count: 25, results: bigRecallRows });
        if (u.hostname.includes('saferproducts.gov')) {
          return Response.json([{
            RecallID: 1,
            RecallNumber: '26-001',
            RecallDate: new Date(fakeNow).toISOString().slice(0, 19),
            Title: 'Budget US Recall',
            URL: 'https://www.cpsc.gov/Recalls/26-001',
            Manufacturers: [{ Name: 'OtherMaker' }],
            Products: [],
            ProductUPCs: [],
          }]);
        }
        if (u.pathname === '/products.json') {
          hits.set(u.hostname, (hits.get(u.hostname) || 0) + 1);
          return Response.json({ products: bigProducts });
        }
        if (u.pathname === '/llms.txt') return new Response('# Store\n- Ok\n', { status: 200 });
        if (u.pathname === '/.well-known/ucp') return Response.json({ ucp: { version: '2026-08-25' } });
        return new Response('', { status: 404 });
      });
      const firstShop = 'byte-budget-0.myshopify.com';
      const r0 = await worker.fetch(new Request(`https://app.eurocompliancestudio.com/api/scan?shop=${firstShop}`), {}, {});
      assert.equal(r0.status, 200);
      assert.equal(r0.headers.get('x-ultrathink-cache'), 'MISS');
      const r0Text = await r0.text();
      const entryBytes = Buffer.byteLength(r0Text, 'utf8');
      assert.ok(entryBytes > 150_000, `Fixture scan should be substantial (~200KB+), got ${entryBytes} bytes`);

      // Immediately re-querying firstShop hits L1
      const r0Hit = await worker.fetch(new Request(`https://app.eurocompliancestudio.com/api/scan?shop=${firstShop}`), {}, {});
      assert.equal(r0Hit.headers.get('x-ultrathink-cache'), 'HIT');
      assert.equal(hits.get(firstShop), 1);

      // Insert enough distinct shops to exceed 2 MiB (well under 64 entries)
      const needed = Math.ceil((2 * 1024 * 1024) / entryBytes) + 2;
      assert.ok(needed < 32, `Expected byte-budget eviction well below 64 entries, needed=${needed}`);
      for (let i = 1; i <= needed; i++) {
        const res = await worker.fetch(new Request(`https://app.eurocompliancestudio.com/api/scan?shop=byte-budget-${i}.myshopify.com`), {}, {});
        assert.equal(res.status, 200);
      }
      // First shop MUST have been evicted by byte budget despite total entries < 64
      const r0After = await worker.fetch(new Request(`https://app.eurocompliancestudio.com/api/scan?shop=${firstShop}`), {}, {});
      assert.equal(r0After.headers.get('x-ultrathink-cache'), 'MISS', 'Oldest L1 entry must be evicted once 2 MiB byte budget is exceeded');
      assert.equal(hits.get(firstShop), 2);
    } finally {
      globalThis.caches = origCaches;
    }
  }

  // 3d) [P2] Hardened parseRetryAfterMs (strict integer delta-seconds + RFC 9110 HTTP-date + bounded cap)
  {
    const nowMs = Date.parse('2026-12-25T12:00:00.000Z');
    assert.equal(parseRetryAfterMs('0', 1200, nowMs), 0);
    assert.equal(parseRetryAfterMs('1', 1200, nowMs), 1000);
    assert.equal(parseRetryAfterMs('999999', 1200, nowMs), 1200);
    assert.equal(parseRetryAfterMs('Fri, 25 Dec 2026 12:00:01 GMT', 1200, nowMs), 1000);
    assert.equal(parseRetryAfterMs('Fri, 25 Dec 2026 12:05:00 GMT', 1200, nowMs), 1200);
    assert.equal(parseRetryAfterMs('Fri, 25 Dec 2026 11:59:55 GMT', 1200, nowMs), 0);
    assert.equal(parseRetryAfterMs('Friday, 25-Dec-26 12:00:01 GMT', 1200, nowMs), 1000);
    assert.equal(parseRetryAfterMs('Fri Dec 25 12:00:01 2026', 1200, nowMs), 1000);
    for (const badRa of ['1.5', '-2', '0x10', '1e2', '+1', 'Sun, 31 Feb 2027 12:00:00 GMT', 'Fri, 25 Dec 2026 25:00:00 GMT', '', null, 'not-a-date']) {
      assert.equal(parseRetryAfterMs(badRa, 1200, nowMs), null, `Must reject invalid Retry-After: ${JSON.stringify(badRa)}`);
    }
    // Live Admin GraphQL retry with HTTP-date Retry-After succeeds cleanly
    const origSetTimeout = globalThis.setTimeout;
    const seenDelays = [];
    t.mock.method(globalThis, 'setTimeout', (fn, ms, ...args) => {
      if (typeof ms === 'number' && ms >= 100 && ms <= 1500) {
        seenDelays.push(ms);
        return origSetTimeout(fn, 0, ...args);
      }
      return origSetTimeout(fn, ms, ...args);
    });
    let calls = 0;
    t.mock.method(globalThis, 'fetch', async () => {
      if (++calls === 1) {
        return new Response('Rate limited', {
          status: 429,
          headers: { 'retry-after': new Date(Date.now() + 5000).toUTCString() },
        });
      }
      return Response.json({ data: { currentAppInstallation: { activeSubscriptions: [] } } });
    });
    const subRes = await fetchActiveAppSubscriptions('ra-date.myshopify.com', 'tok');
    assert.equal(subRes.is_pro, false);
    assert.equal(calls, 2);
    assert.ok(seenDelays.some((d) => d >= 1200 && d <= 1500), `HTTP-date Retry-After should cap base at 1200ms (+jitter<=1500ms), got ${JSON.stringify(seenDelays)}`);
  }
});
