import assert from 'node:assert/strict';
import test from 'node:test';
import worker, { parseByteRange } from './src/index.js';
import { createRecallMatcher } from './src/recall_matcher.js';
import { sanitizeStoreDomain } from './src/recall_geo.js';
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

/** Naive O(P * R) brute-force reference oracle for differential verification against createRecallMatcher(). */
function bruteForceMatch(matcher, products, recalls) {
  const rank = { barcode: 0, sku: 1, brand: 2 };
  const out = [];
  for (let p = 0; p < products.length; p++) {
    const product = products[p];
    const variants = product.variants || [];
    const normTitle = matcher.normalizeBrand(product.title);
    const vendor = matcher.normalizeBrand(product.vendor);
    const paddedTitle = ' ' + normTitle + ' ';
    const hits = [];
    for (let r = 0; r < recalls.length; r++) {
      const record = recalls[r];
      const codes = matcher.identifiers((Array.isArray(record.gtins) && record.gtins.length) ? record.gtins : [record.gtin]);
      const brand = matcher.usableBrand(record.brand);
      let best = null;
      for (let c = 0; c < codes.length; c++) {
        const code = codes[c];
        const g14 = code.padStart(14, '0');
        for (let v = 0; v < variants.length; v++) {
          const b = matcher.numericIdentifier(variants[v].barcode);
          if (b && b.padStart(14, '0') === g14) {
            if (!best || best.kind !== 'barcode' || c < best.c) best = { kind: 'barcode', reason: `GTIN Match (${code})`, c };
          }
          const s = matcher.numericIdentifier(variants[v].sku);
          if (s && s === code) {
            if (!best || best.kind === 'brand' || (best.kind === 'sku' && c < best.c)) best = { kind: 'sku', reason: `Numeric SKU overlap (${code})`, c };
          }
        }
      }
      if (!best && brand && (vendor === brand || paddedTitle.includes(' ' + brand + ' '))) {
        best = { kind: 'brand', reason: `Brand overlap (${record.brand})`, c: Infinity };
      }
      if (best) {
        hits.push({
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
    for (const h of hits) out.push(h);
  }
  return out.sort((a, b) => rank[a.match_kind] - rank[b.match_kind]);
}

test('Differential Oracle Fuzz: createRecallMatcher matches O(P*R) brute-force oracle across 1,000 seeded catalogs', () => {
  const matcher = createRecallMatcher();
  const rng = mulberry32(0x186001);
  const brands = ['Acme', 'Café Éclair', 'Nordic Home', 'Lumen Pro', 'Sans Marque', 'Generic', 'None', 'AB', 'Zürich Tech', 'Bambino Care'];
  const gtins = ['0012345678905', '12345678905', '00012345678905', '4006381333931', '12345678', '00000000', 'bad-code', '9780140449136', ''];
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
    const expected = bruteForceMatch(matcher, products, recalls);
    assert.deepEqual(actual, expected, `Differential mismatch at iteration ${iter}`);
  }
});

test('Fuzz: parseByteRange & sanitizeStoreDomain handle 500 adversarial inputs safely', () => {
  const rng = mulberry32(0x186002);
  const chars = 'bytes=0123456789- ,/abcXYZ\r\n';
  for (let i = 0; i < 400; i++) {
    let hdr = '';
    const len = Math.floor(rng() * 36);
    for (let j = 0; j < len; j++) hdr += chars[Math.floor(rng() * chars.length)];
    const total = Math.floor(rng() * 10_000);
    const parsed = parseByteRange(hdr, total);
    if (parsed !== 'invalid' && parsed !== 'multi') {
      assert.ok(parsed.start >= 0 && parsed.end < total && parsed.start <= parsed.end);
    }
  }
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
