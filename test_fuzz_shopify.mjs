import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import worker, { parseByteRange } from './src/index.js';
import { createRecallMatcher } from './src/recall_matcher.js';
import { buildScanReport, fetchActiveAppSubscriptions, sanitizeStoreDomain } from './src/recall_geo.js';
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
});
