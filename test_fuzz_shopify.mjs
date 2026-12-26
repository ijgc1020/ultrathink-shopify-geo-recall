import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import worker, { parseByteRange } from './src/index.js';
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
  const EXPECTED_UA = 'Ultrathink Labs/1.8.11 (+https://app.eurocompliancestudio.com)';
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
