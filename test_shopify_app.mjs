/** High-power HMAC, App Bridge JWT, AES-GCM cookie, GDPR webhook, billing, GTIN recall, and live scan tests. */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import pkg from './package.json' with { type: 'json' };
import worker from './src/index.js';
import * as recallGeo from './src/recall_geo.js';
import { fetchActiveAppSubscriptions, matchCatalogRecalls } from './src/recall_geo.js';
import {
  isValidShopDomain,
  openTokenCookie,
  readCookie,
  sealTokenCookie,
  timingSafeEqualBytes,
  timingSafeEqualStrings,
  verifyOAuthHmac,
  verifySessionTokenJwt,
  verifySessionTokenJwtDetailed,
} from './src/shopify_crypto.js';

const BASE = 'https://app.eurocompliancestudio.com';
const SECRET = 'test_shopify_secret_key_2026';
const API_KEY = 'c0e7a4105741812ff095e69ed281f8ab';
const LIVE_NETWORK = process.env.LIVE_NETWORK === '1';
const now = Math.floor(Date.now() / 1000);
const ENV = {
  SHOPIFY_API_KEY: API_KEY,
  SHOPIFY_API_SECRET: SECRET,
  SHOPIFY_TEST_MODE: '1',
  ULTRATHINK_API_BASE: 'https://api.eurocompliancestudio.com',
  PRO_PRICE_USD: '14.00',
  TRIAL_DAYS: '7',
};
const ENV_PROD = { ...ENV, SHOPIFY_TEST_MODE: '0' };

function call(path, init = {}, env = ENV, ctx = {}) {
  return worker.fetch(new Request(`${BASE}${path}`, init), env, ctx);
}

function signTestJwt(payload, secret = SECRET, header = { alg: 'HS256', typ: 'JWT' }) {
  const b64u = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  const h = b64u(header);
  const p = b64u(payload);
  const sig = crypto.createHmac('sha256', secret).update(`${h}.${p}`).digest('base64url');
  return `${h}.${p}.${sig}`;
}

function signOAuthParams(params, secret = SECRET) {
  const escK = (s) => String(s).replace(/%/g, '%25').replace(/&/g, '%26').replace(/=/g, '%3D');
  const escV = (s) => String(s).replace(/%/g, '%25').replace(/&/g, '%26');
  const sp = new URLSearchParams(params);
  const pairs = [...sp.entries()].filter(([k]) => k !== 'hmac' && k !== 'signature');
  pairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const msg = pairs.map(([k, v]) => `${escK(k)}=${escV(v)}`).join('&');
  sp.set('hmac', crypto.createHmac('sha256', secret).update(msg, 'utf8').digest('hex'));
  return sp;
}

async function withMockFetch(mockFn, runFn) {
  const origFetch = globalThis.fetch;
  globalThis.fetch = mockFn;
  try {
    return await runFn(origFetch);
  } finally {
    globalThis.fetch = origFetch;
  }
}

const MOCK_PNG_BYTES = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d]);
const MOCK_MP4_BYTES = new Uint8Array(256);
MOCK_MP4_BYTES.set([0x00, 0x00, 0x00, 0x18, 0x66, 0x74, 0x79, 0x70, 0x69, 0x73, 0x6f, 0x6d], 0);
for (let i = 12; i < MOCK_MP4_BYTES.length; i++) MOCK_MP4_BYTES[i] = i & 0xff;

function createOfflineFixtureFetch() {
  const todayIso = new Date().toISOString();
  const colourpopProducts = [
    { id: 1001, handle: 'super-shock-shadow', title: 'Super Shock Shadow', vendor: 'ColourPop', variants: [{ price: '7.00', sku: 'CP-SSS-01', barcode: '810012345678', available: true }] },
    { id: 1002, handle: 'lippie-stix', title: 'Lippie Stix', vendor: 'ColourPop', variants: [{ price: '8.00', sku: 'CP-LS-02', barcode: '810012345685', available: true }] },
    { id: 1003, handle: 'pretty-fresh-tint', title: 'Pretty Fresh Tinted Moisturizer', vendor: 'ColourPop', variants: [{ price: '15.00', sku: 'CP-PF-03', barcode: '810012345692', available: true }] },
    { id: 1004, handle: 'brow-boss-gel', title: 'Brow Boss Gel', vendor: 'ColourPop', variants: [{ price: '8.00', sku: 'CP-BB-04', barcode: '810012345708', available: true }] },
    { id: 1005, handle: 'lux-lip-oil', title: 'Lux Lip Oil', vendor: 'ColourPop', variants: [{ price: '10.00', sku: 'CP-LL-05', barcode: '810012345715', available: true }] },
    { id: 1006, handle: 'ultra-blotted-lip', title: 'Ultra Blotted Lip', vendor: 'ColourPop', variants: [{ price: '9.00', sku: 'CP-UB-06', barcode: '', available: true }] },
  ];
  const rappelConsoResults = [
    { numero_fiche: '2026-12-001', marque_produit: 'Maison Lumiere', libelle: 'Bougie parfumee', identification_produits: ['3760123456789$LOT01$2026-12-01'], lien_vers_la_fiche_rappel: 'https://rappel.conso.gouv.fr/fiche-rappel/2026-12-001', date_publication: todayIso },
    { numero_fiche: '2026-12-002', marque_produit: 'Atelier Nord', libelle: 'Gourde inox 500ml', identification_produits: ['3760123456796$LOT02$2026-12-02'], lien_vers_la_fiche_rappel: 'https://rappel.conso.gouv.fr/fiche-rappel/2026-12-002', date_publication: todayIso },
    { numero_fiche: '2026-12-003', marque_produit: 'Bambino Care', libelle: 'Biberon verre', identification_produits: ['3760123456802$LOT03$2026-12-03'], lien_vers_la_fiche_rappel: 'https://rappel.conso.gouv.fr/fiche-rappel/2026-12-003', date_publication: todayIso },
    { numero_fiche: '2026-12-004', marque_produit: 'Veloce Sport', libelle: 'Casque urbain', identification_produits: ['3760123456819$LOT04$2026-12-04'], lien_vers_la_fiche_rappel: 'https://rappel.conso.gouv.fr/fiche-rappel/2026-12-004', date_publication: todayIso },
  ];
  const cpscResults = [
    { RecallID: 9001, RecallNumber: '26-001', RecallDate: todayIso, Title: 'Nordic Kettle Recall', URL: 'https://www.cpsc.gov/Recalls/2026/nordic-kettle', ProductUPCs: [{ UPC: '012345678905' }], Products: [{ Name: 'Nordic Kettle' }], Manufacturers: [{ Name: 'Nordic Home' }] },
    { RecallID: 9002, RecallNumber: '26-002', RecallDate: todayIso, Title: 'Solar Power Bank Recall', URL: 'https://www.cpsc.gov/Recalls/2026/solar-bank', ProductUPCs: [{ UPC: '012345678912' }], Products: [{ Name: 'Solar Power Bank' }], Manufacturers: [{ Name: 'Lumen Pro' }] },
    { RecallID: 9003, RecallNumber: '26-003', RecallDate: todayIso, Title: 'Infant Sleep Sack Recall', URL: 'https://www.cpsc.gov/Recalls/2026/sleep-sack', ProductUPCs: [{ UPC: '012345678929' }], Products: [{ Name: 'Infant Sleep Sack' }], Manufacturers: [{ Name: 'Cozy Nest' }] },
    { RecallID: 9004, RecallNumber: '26-004', RecallDate: todayIso, Title: 'Camping Stove Recall', URL: 'https://www.cpsc.gov/Recalls/2026/camp-stove', ProductUPCs: [{ UPC: '012345678936' }], Products: [{ Name: 'Camping Stove' }], Manufacturers: [{ Name: 'Trail Peak' }] },
  ];
  return async (input, init = {}) => {
    const u = typeof input === 'string' ? input : input?.url || String(input);
    const method = (init?.method || 'GET').toUpperCase();
    if (u.includes('raw.githubusercontent.com') && u.endsWith('billing_fix_proof.png')) {
      return new Response(method === 'HEAD' ? null : MOCK_PNG_BYTES, {
        status: 200,
        headers: { 'content-type': 'image/png', 'content-length': String(MOCK_PNG_BYTES.byteLength), etag: '"fixture-proof-png"' },
      });
    }
    if (u.includes('raw.githubusercontent.com') && (u.endsWith('demo_screencast.mp4') || u.endsWith('walkthrough-1.7.mp4'))) {
      return new Response(method === 'HEAD' ? null : MOCK_MP4_BYTES, {
        status: 200,
        headers: { 'content-type': 'video/mp4', 'content-length': String(MOCK_MP4_BYTES.byteLength), 'accept-ranges': 'bytes', etag: '"fixture-demo-mp4"' },
      });
    }
    if (u.startsWith('https://colourpop.com/products.json')) {
      return Response.json({ products: colourpopProducts });
    }
    if (u === 'https://colourpop.com/llms.txt' || u === 'https://colourpop.com/.well-known/ucp') {
      return new Response('Not Found', { status: 404 });
    }
    if (u.includes('data.economie.gouv.fr')) {
      return Response.json({ total_count: rappelConsoResults.length, results: rappelConsoResults });
    }
    if (u.includes('saferproducts.gov')) {
      return Response.json(cpscResults);
    }
    throw new Error(`Unexpected live network fetch in offline test mode: ${u}`);
  };
}

if (!LIVE_NETWORK) {
  globalThis.fetch = createOfflineFixtureFetch();
}

// 1. Health, Embedded CSP frame-ancestors, Security Headers, App Bridge meta, and JS syntax check
const hResp = await call('/health');
assert.equal(hResp.headers.get('cache-control'), 'no-store');
assert.equal(hResp.headers.get('x-content-type-options'), 'nosniff');
assert.equal(hResp.headers.get('referrer-policy'), 'strict-origin-when-cross-origin');
assert.equal(hResp.headers.get('strict-transport-security'), 'max-age=31536000; includeSubDomains');
assert.equal(hResp.headers.get('permissions-policy'), 'camera=(), microphone=(), geolocation=()');
assert.equal(hResp.headers.get('x-permitted-cross-domain-policies'), 'none');
assert.equal(hResp.headers.get('cross-origin-opener-policy'), 'same-origin');
assert.equal(hResp.headers.get('access-control-allow-origin'), null, 'Untrusted/no-Origin API calls must not return wildcard ACAO');
assert.equal(hResp.headers.get('vary'), 'Origin');
const h = await hResp.json();
assert.equal(h.status, 'ok');
assert.equal(h.version, pkg.version);
// Webhook 405 must emit RFC 9110 Allow: POST + COOP, while embedded /app omits COOP so Shopify Admin iframe stays intact
const wh405 = await call('/webhooks/compliance', { method: 'GET' });
assert.equal(wh405.status, 405);
assert.equal(wh405.headers.get('allow'), 'POST');
assert.equal(wh405.headers.get('cross-origin-opener-policy'), 'same-origin');
const embResp = await call('/app?shop=demo-store.myshopify.com&embedded=1');
assert.equal(embResp.status, 200);
assert.equal(embResp.headers.get('cross-origin-opener-policy'), null, 'Embedded Shopify Admin iframe must not set COOP same-origin');
assert.equal(h.domain, 'app.eurocompliancestudio.com');
assert.equal('createProSubscription' in recallGeo, false, 'Dead createProSubscription must be removed');
assert.equal('fetchAdminProducts' in recallGeo, false, 'Dead fetchAdminProducts must be removed');

// CORS allowlist enforcement on /api/* and /health
for (const allowedOrigin of ['https://app.eurocompliancestudio.com', 'https://admin.shopify.com', 'https://eurocompliancestudio.com']) {
  const cResp = await call('/health', { headers: { origin: allowedOrigin } });
  assert.equal(cResp.headers.get('access-control-allow-origin'), allowedOrigin);
  assert.equal(cResp.headers.get('vary'), 'Origin');
}
for (const badOrigin of ['https://evil.example', 'https://app.eurocompliancestudio.com.evil.example', 'http://admin.shopify.com']) {
  const bResp = await call('/health', { headers: { origin: badOrigin } });
  assert.equal(bResp.headers.get('access-control-allow-origin'), null, `Must omit ACAO for ${badOrigin}`);
  assert.equal(bResp.headers.get('vary'), 'Origin');
}

// /robots.txt and /sitemap.xml crawl hygiene
const robotsRes = await call('/robots.txt');
assert.equal(robotsRes.status, 200);
assert.equal(robotsRes.headers.get('content-type'), 'text/plain; charset=utf-8');
assert.equal(robotsRes.headers.get('strict-transport-security'), 'max-age=31536000; includeSubDomains');
const robotsBody = await robotsRes.text();
assert.equal(
  robotsBody,
  'User-agent: *\nAllow: /\nDisallow: /app\nDisallow: /api/\nDisallow: /auth/\nDisallow: /webhooks/\nDisallow: /proof-billing.png\nSitemap: https://app.eurocompliancestudio.com/sitemap.xml\n',
);
assert.equal((await call('/robots.txt', { method: 'HEAD' })).status, 200);

const sitemapRes = await call('/sitemap.xml');
assert.equal(sitemapRes.status, 200);
assert.equal(sitemapRes.headers.get('content-type'), 'application/xml; charset=utf-8');
assert.equal(sitemapRes.headers.get('strict-transport-security'), 'max-age=31536000; includeSubDomains');
const sitemapBody = await sitemapRes.text();
assert(sitemapBody.includes('<loc>https://app.eurocompliancestudio.com/</loc>'));
assert.equal((await call('/sitemap.xml', { method: 'HEAD' })).status, 200);

// Top-level Shopify install with verified fresh hmac + shop (not embedded, no session) immediately redirects to OAuth; forged or stale hmac must NOT redirect!
const validAutoSp = signOAuthParams({ shop: 'acme.myshopify.com', timestamp: String(now) });
const autoAuth = await call(`/app?${validAutoSp}`);
assert.equal(autoAuth.status, 302);
assert((autoAuth.headers.get('location') || '').startsWith('https://acme.myshopify.com/admin/oauth/authorize?'));
assert.equal(autoAuth.headers.get('cache-control'), 'no-store');
const forgedAutoAuth = await call(`/app?shop=acme.myshopify.com&hmac=abcd1234&timestamp=${now}`);
assert.equal(forgedAutoAuth.status, 200, 'Forged hmac must not trigger OAuth redirect or overwrite ut_oauth_state');
assert.equal(forgedAutoAuth.headers.get('set-cookie'), null);
const staleAutoSp = signOAuthParams({ shop: 'acme.myshopify.com', timestamp: '1700000000' });
const staleAutoAuth = await call(`/app?${staleAutoSp}`);
assert.equal(staleAutoAuth.status, 200, 'Stale timestamp hmac must not trigger OAuth redirect');
assert.equal(staleAutoAuth.headers.get('set-cookie'), null);

const appResp = await call('/app?shop=acme.myshopify.com&embedded=1');
const EXPECTED_CSP_ACME = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline' https://cdn.shopify.com https://static.cloudflareinsights.com",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: https://cdn.shopify.com",
  "connect-src 'self' https://cdn.shopify.com https://cloudflareinsights.com",
  "font-src 'self' data:",
  'frame-ancestors https://acme.myshopify.com https://admin.shopify.com',
  "base-uri 'self'",
  "object-src 'none'",
  "form-action 'self' https://admin.shopify.com",
  'upgrade-insecure-requests',
].join('; ') + ';';
assert.equal(appResp.headers.get('content-security-policy'), EXPECTED_CSP_ACME);
assert.equal(appResp.headers.get('x-frame-options'), null, 'Embedded HTML must NEVER send X-Frame-Options');
assert.equal(appResp.headers.get('x-content-type-options'), 'nosniff');
assert.equal(appResp.headers.get('x-permitted-cross-domain-policies'), 'none');
assert.equal(appResp.headers.get('link'), '<https://cdn.shopify.com>; rel=preconnect');
assert.equal(appResp.headers.get('cache-control'), 'private, no-store');
assert.equal(appResp.headers.get('referrer-policy'), 'strict-origin-when-cross-origin');
assert.equal(appResp.headers.get('strict-transport-security'), 'max-age=31536000; includeSubDomains');
assert.equal(appResp.headers.get('permissions-policy'), 'camera=(), microphone=(), geolocation=()');
assert.equal(appResp.headers.get('x-robots-tag'), 'noindex, nofollow');
const html = await appResp.text();
assert(html.includes('<meta name="robots" content="noindex, nofollow" />'));
assert(!html.includes('rel="canonical"'));
assert(html.includes(`name="shopify-api-key" content="${API_KEY}"`));
assert(html.includes('cdn.shopify.com/shopifycloud/app-bridge.js'));
const publicRootResp = await call('/');
assert.equal(publicRootResp.headers.get('x-robots-tag'), null);
const publicRootHtml = await publicRootResp.text();
assert(publicRootHtml.includes('<link rel="canonical" href="https://app.eurocompliancestudio.com/" />'));
assert(publicRootHtml.includes('property="og:title"') && publicRootHtml.includes('name="twitter:card"'));
assert(!publicRootHtml.includes('name="robots" content="noindex'));
assert(publicRootHtml.includes(`name="shopify-api-key" content="${API_KEY}"`));
assert(!publicRootHtml.includes('cdn.shopify.com/shopifycloud/app-bridge.js'), 'Public standalone root without Shopify context must omit App Bridge Next');
for (const noindexPath of ['/app', '/app/settings', '/?shop=acme.myshopify.com', '/?host=abc', '/?embedded=1']) {
  const nr = await call(noindexPath);
  assert.equal(nr.headers.get('x-robots-tag'), 'noindex, nofollow', `Expected noindex header on ${noindexPath}`);
  const nh = await nr.text();
  assert(nh.includes('<meta name="robots" content="noindex, nofollow" />'), `Expected noindex meta on ${noindexPath}`);
}
assert((await (await call('/app')).text()).includes('cdn.shopify.com/shopifycloud/app-bridge.js'), 'Application URL /app must keep App Bridge script');
assert(/await fetch\(['"]\/api\/session-check['"]\)/.test(html));
assert(html.includes('https://eurocompliancestudio.com/privacy'));
assert(/\.Authorization\b/.test(html) && html.includes('/api/billing/status?shop='));
assert(html.includes('URL.revokeObjectURL'));
assert(html.includes('authenticatedShop'));
const inlineScripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)]
  .filter((m) => !/\bsrc\s*=/i.test(m[1]))
  .map((m) => m[2]);
assert(inlineScripts.length >= 1, 'Expected at least one inline <script>');
for (const src of inlineScripts) new Function(src);
const scriptSrc = inlineScripts[0];

// Verify EVERY $(id) DOM reference in inline script exists in rendered HTML
const allInlineJs = inlineScripts.join('\n');
const referencedIds = new Set([...allInlineJs.matchAll(/\$\(\s*['"]([a-zA-Z0-9_-]+)['"]\s*\)/g)].map((m) => m[1]));
for (const id of ['upgradeTopBtn', 'managePlansLink', 'btnChooseFree', 'btnChoosePro']) referencedIds.add(id);
assert(referencedIds.size >= 12, `Expected >=12 DOM ID references, got ${referencedIds.size}`);
for (const id of referencedIds) {
  assert(new RegExp(`\\bid="${id}"`).test(html), `Missing DOM element id="${id}" referenced by $('${id}') in rendered HTML`);
}

// Design craft, accessibility, OKLCH, responsive mobile 2x2 KPI, and SVG identity invariants
assert(html.includes('<a class="skip" href="#main">Skip to catalog scanner</a>') && html.includes('<main id="main">'), 'Expected WCAG 2.4.1 skip link and main landmark');
assert(html.includes('aria-describedby="shopHint shopErr"') && html.includes('<div id="shopErr" class="err-msg" role="alert"></div>'), 'Expected WCAG 3.3.1 persistent inline #shopErr alert');
assert(/\.header a,\.foot a\s*\{display:inline-flex;align-items:center;min-height:36px;/.test(html), 'Expected WCAG 2.5.8 global 36px link targets');
assert(html.includes('<label for="shop"'), 'Expected explicit <label for="shop">');
assert(html.includes('tabular-nums'), 'Expected font-variant-numeric: tabular-nums');
assert(html.includes('prefers-reduced-motion'), 'Expected @media (prefers-reduced-motion: reduce)');
assert(html.includes('aria-live="polite"') && html.includes('role="status"'), 'Expected accessible toast/status aria-live region');
assert(html.includes('<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,'), 'Expected inline SVG favicon');
assert(/@media\s*\(max-width:\s*560px\)\s*\{[\s\S]*?\.kpi\s*\{[^}]*grid-template-columns:\s*repeat\(2,/i.test(html), 'Expected mobile <=560px 2x2 .kpi grid');
assert(html.includes('oklch(') && html.includes('env(safe-area-inset-') && html.includes(':focus-visible'), 'Expected OKLCH tokens, safe-area insets, and :focus-visible');
assert(html.includes('text-wrap:balance') && html.includes('text-wrap:pretty') && html.includes('max-width:960px'), 'Expected fluid typography wrap rules and 960px container');
assert(html.includes('Scanning catalog…') && html.includes('skel-wrap'), 'Expected loading placeholder loading state');
assert(!/[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/u.test(html), 'Rendered HTML must use crisp inline SVGs, zero emojis');

// Execute client esc(), syncPricingLinks(), and runScan() flows directly to verify XSS, open-redirect, skeleton, verified, recall-alert, and error UX
const makeMockEl = (extra = {}) => ({
  href: '',
  value: '',
  innerHTML: '',
  className: '',
  disabled: false,
  attrs: {},
  classList: {
    set: new Set(),
    add(c) { this.set.add(c); },
    remove(c) { this.set.delete(c); },
    toggle(c, on) { if (on) this.set.add(c); else this.set.delete(c); },
  },
  setAttribute(k, v) { this.attrs[k] = v; this[k] = v; },
  removeAttribute(k) { delete this.attrs[k]; },
  ...extra,
});
const mockEls = {
  shop: makeMockEl({ value: 'acme.myshopify.com' }),
  shopErr: makeMockEl({ textContent: '' }),
  scanBtn: makeMockEl(),
  out: makeMockEl(),
  toast: makeMockEl(),
  upgradeTopBtn: makeMockEl(),
  managePlansLink: makeMockEl(),
  btnChooseFree: makeMockEl(),
  btnChoosePro: makeMockEl(),
  planPill: makeMockEl(),
  cardFree: makeMockEl(),
  cardPro: makeMockEl(),
  freeBadge: makeMockEl(),
  proBadge: makeMockEl(),
};
let sawSkeletonMidScan = false;
let mockScanPayload = {
  ok: true,
  status: 200,
  body: {
    ai_shopping_geo_score: 85,
    products_scanned: 12,
    has_llms_txt: true,
    catalog_source: 'shopify_admin_graphql',
    global_recalls_checked: 40,
    recall_alerts_count: 0,
    recall_alerts: [],
    generated_llms_txt: '# acme.myshopify.com\n',
  },
};
const clientCheck = new Function('document', 'window', 'fetch', 'setTimeout', 'clearTimeout', `${scriptSrc}\nreturn { esc, syncPricingLinks, runScan, refreshBillingStatus, getUrl: () => managedPricingUrl };`)(
  { getElementById: (id) => mockEls[id] || null },
  { addEventListener() {} },
  async (u) => {
    if (String(u).startsWith('/api/scan')) {
      if (mockEls.scanBtn.disabled && mockEls.scanBtn.innerHTML.includes('Scanning catalog…') && mockEls.out.innerHTML.includes('skel-wrap')) {
        sawSkeletonMidScan = true;
      }
      return { ok: mockScanPayload.ok, status: mockScanPayload.status, json: async () => mockScanPayload.body };
    }
    if (String(u).startsWith('/api/billing/status')) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          authenticated: true,
          shop: 'acme.myshopify.com',
          is_pro: true,
          current_plan: 'Pro Plan ($14.00/mo)',
          managed_pricing_url: 'https://admin.shopify.com/store/acme/charges/ultrathink-geo-recall-shield/pricing_plans',
        }),
      };
    }
    return { ok: false, status: 404, json: async () => ({}) };
  },
  () => 1,
  () => {},
);
assert.equal(clientCheck.esc(`a'b"<>&`), 'a&#39;b&quot;&lt;&gt;&amp;');
const initialUrl = clientCheck.getUrl();
clientCheck.syncPricingLinks('javascript:alert(1)');
clientCheck.syncPricingLinks('https://evil.com/charges/x/pricing_plans');
assert.equal(clientCheck.getUrl(), initialUrl, 'Non-Shopify URLs must be rejected by syncPricingLinks');
clientCheck.syncPricingLinks('https://admin.shopify.com/store/demo/charges/ultrathink-geo-recall-shield/pricing_plans');
assert.equal(mockEls.upgradeTopBtn.href, 'https://admin.shopify.com/store/demo/charges/ultrathink-geo-recall-shield/pricing_plans');

// Verify runScan() mid-flight loading placeholder, verified state, recall-alert state (with javascript: URL stripped), error state, and Pro billing UI state
await clientCheck.runScan();
assert.equal(sawSkeletonMidScan, true, 'Expected loading placeholder + disabled Scanning catalog… button while runScan() is in flight');
assert.equal(mockEls.scanBtn.disabled, false);
assert(mockEls.out.innerHTML.includes('No overlaps in the sampled notices'));
assert(mockEls.out.innerHTML.includes('Admin GraphQL'));
assert(mockEls.toast.innerHTML.includes('12 products checked'));

await clientCheck.refreshBillingStatus();
assert.equal(mockEls.cardPro.classList.set.has('active'), true);
assert.equal(mockEls.cardFree.classList.set.has('active'), false);
assert(mockEls.planPill.innerHTML.includes('Pro Plan ($14.00/mo)'));
assert(mockEls.upgradeTopBtn.innerHTML.includes('Manage Pro plan'));

// Verify refreshBillingStatus() retries once with a fresh App Bridge Bearer token on 401/unauthenticated first attempt
{
  let billingCalls = 0;
  let tokenCalls = 0;
  const retryEls = {
    shop: makeMockEl({ value: 'acme.myshopify.com' }),
    shopErr: makeMockEl({ textContent: '' }),
    scanBtn: makeMockEl(),
    out: makeMockEl(),
    toast: makeMockEl(),
    upgradeTopBtn: makeMockEl(),
    managePlansLink: makeMockEl(),
    btnChooseFree: makeMockEl(),
    btnChoosePro: makeMockEl(),
    planPill: makeMockEl(),
    cardFree: makeMockEl(),
    cardPro: makeMockEl(),
    freeBadge: makeMockEl(),
    proBadge: makeMockEl(),
  };
  const retryClient = new Function('document', 'window', 'fetch', 'setTimeout', 'clearTimeout', `${scriptSrc}\nreturn { refreshBillingStatus };`)(
    { getElementById: (id) => retryEls[id] || null },
    { addEventListener() {}, shopify: { idToken: async () => `tok_${++tokenCalls}` } },
    async (_u, opts) => {
      billingCalls++;
      if (billingCalls === 1) {
        assert.equal(opts?.headers?.Authorization, 'Bearer tok_1');
        return { ok: false, status: 401, json: async () => ({ authenticated: false }) };
      }
      assert.equal(opts?.headers?.Authorization, 'Bearer tok_2');
      return { ok: true, status: 200, json: async () => ({ authenticated: true, shop: 'acme.myshopify.com', is_pro: false }) };
    },
    () => 1,
    () => {},
  );
  assert.equal(await retryClient.refreshBillingStatus(), true);
  assert.equal(billingCalls, 2, 'refreshBillingStatus must retry once with a fresh Authorization token');
}

mockScanPayload = {
  ok: true,
  status: 200,
  body: {
    ai_shopping_geo_score: 45,
    products_scanned: 8,
    has_llms_txt: false,
    catalog_source: 'products_json',
    global_recalls_checked: 40,
    recall_alerts_count: 2,
    recall_alerts: [
      { product_title: 'Kids Bottle', match_reason: 'GTIN Match (3760123456789)', recall_source: 'FR_RAPPELCONSO', recall_reference: '2026-01', official_url: 'https://rappel.conso.gouv.fr/1' },
      { product_title: 'Unsafe Link Item', match_reason: 'Brand Match', recall_source: 'US_CPSC', recall_reference: '2026-02', official_url: 'javascript:evil()' },
    ],
    generated_llms_txt: '# acme.myshopify.com\n',
  },
};
await clientCheck.runScan();
assert(mockEls.out.innerHTML.includes('2 possible recall matches'));
assert(mockEls.out.innerHTML.includes('https://rappel.conso.gouv.fr/1'));
assert(!mockEls.out.innerHTML.includes('javascript:evil()'), 'Non-HTTP official_url must be blocked in recall cards');
assert(mockEls.toast.innerHTML.includes('2 possible matches to review'));

mockScanPayload = { ok: false, status: 400, body: { error: 'Invalid public Shopify store domain' } };
await clientCheck.runScan();
assert.equal(mockEls.scanBtn.disabled, false);
assert(mockEls.out.innerHTML.includes('role="alert"') && mockEls.out.innerHTML.includes('Catalog scan failed') && mockEls.out.innerHTML.includes('Invalid public Shopify store domain'));
assert.equal(mockEls.shopErr.textContent, 'Invalid public Shopify store domain');
assert.equal(mockEls.shop.attrs['aria-invalid'], 'true');

// Empty #shop submission must populate persistent #shopErr alert and aria-invalid="true" (WCAG 3.3.1)
const emptyClient = new Function('document', 'window', 'fetch', 'setTimeout', 'clearTimeout', `${scriptSrc}\nreturn { runScan };`)(
  { getElementById: (id) => ({ shop: makeMockEl({ value: '   ' }), shopErr: mockEls.shopErr, scanBtn: makeMockEl(), out: makeMockEl(), toast: makeMockEl() })[id] || null },
  { addEventListener() {} },
  async () => { throw new Error('Should not fetch on empty shop'); },
  () => 1,
  () => {},
);
mockEls.shopErr.textContent = '';
await emptyClient.runScan();
assert.equal(mockEls.shopErr.textContent, 'Enter a store domain to scan.');

// 2. Mandatory GDPR Compliance Webhook HMAC verification (GET->405, >262KB->413, bad->401, good->200)
const payload = JSON.stringify({ shop_id: 123, shop_domain: 'acme.myshopify.com', note: 'café' });
for (const whPath of ['/webhooks/compliance', '/app/webhooks/compliance']) {
  assert.equal((await call(whPath, { method: 'GET' })).status, 405);
  assert.equal((await call(whPath, { method: 'POST', body: payload })).status, 401);
  assert.equal((await call(whPath, { method: 'POST', headers: { 'x-shopify-hmac-sha256': 'ZmFrZQ==' }, body: payload })).status, 401);
  assert.equal((await call(whPath, { method: 'POST', body: 'x'.repeat(262_145) })).status, 413);
  const goodHmac = crypto.createHmac('sha256', SECRET).update(Buffer.from(payload, 'utf8')).digest('base64');
  const whOk = await call(whPath, {
    method: 'POST',
    headers: { 'x-shopify-hmac-sha256': goodHmac, 'x-shopify-topic': 'customers/redact' },
    body: payload,
  });
  assert.equal(whOk.status, 200);
  assert.equal((await whOk.json()).pii_stored, false);
}

// 3. Shopify OAuth /auth state cookie, CRLF rejection, ASCII HMAC ordering, and Login-CSRF protection
assert.equal(isValidShopDomain('acme.myshopify.com'), true);
assert.equal(isValidShopDomain(' acme.myshopify.com '), false);
assert.equal(isValidShopDomain('acme.myshopify.com\r\n'), false);
assert.equal(isValidShopDomain('acme.myshopify.com\nX-Evil: 1'), false);
assert.equal(await timingSafeEqualStrings('abc123', 'abc123'), true);
assert.equal(await timingSafeEqualStrings('abc123', 'abc124'), false);
assert.equal(await timingSafeEqualStrings('abc', 'abcd'), false);
assert.equal(await timingSafeEqualBytes(new Uint8Array([1, 2]), new Uint8Array([1, 2])), true);
assert.equal(await timingSafeEqualBytes(new Uint8Array([1, 2]), new Uint8Array([1, 2, 3])), false);

assert.equal((await call('/auth?shop=evil.com')).status, 400);
assert.equal((await call('/auth?shop=acme.myshopify.com%0d%0a')).status, 400);
assert.equal((await call('/auth?shop=acme.myshopify.com%0d%0aLocation:https://evil.com')).status, 400);
const crlfAppResp = await call('/app?shop=acme.myshopify.com%0d%0aX-Injected:1&embedded=1');
assert.equal(
  crlfAppResp.headers.get('content-security-policy'),
  EXPECTED_CSP_ACME.replace('frame-ancestors https://acme.myshopify.com https://admin.shopify.com', 'frame-ancestors https://admin.shopify.com'),
);
assert.equal(crlfAppResp.headers.get('x-frame-options'), null);

const authStart = await call('/auth?shop=ACME.myshopify.com');
assert.equal(authStart.status, 302);
assert((authStart.headers.get('location') || '').startsWith('https://acme.myshopify.com/admin/oauth/authorize?'));
assert((authStart.headers.get('set-cookie') || '').includes('ut_oauth_state='));
assert.equal(authStart.headers.get('cache-control'), 'no-store');
assert.equal((await call('/auth/callback?shop=acme.myshopify.com&code=123&hmac=deadbeef')).status, 401);

const oauthMsg = 'code=abc123&shop=acme.myshopify.com&timestamp=1700000000';
const oauthHmac = crypto.createHmac('sha256', SECRET).update(oauthMsg, 'utf8').digest('hex');
const cbTestOk = await call(`/auth/callback?${oauthMsg}&hmac=${oauthHmac}`);
assert.equal(cbTestOk.status, 200);
assert((cbTestOk.headers.get('set-cookie') || '').includes('ut_oauth_state=;'));
assert((cbTestOk.headers.get('set-cookie') || '').includes('Max-Age=0'));

// Test mode still rejects mismatched state when either cookie or query state is present
const cbTestMismatch = await call(`/auth/callback?${oauthMsg}&hmac=${oauthHmac}`, {
  headers: { cookie: 'ut_oauth_state=expected_state' },
});
assert.equal(cbTestMismatch.status, 403);
assert((cbTestMismatch.headers.get('set-cookie') || '').includes('Max-Age=0'));

// ASCII byte-order OAuth HMAC sorting ('A_param' < 'a_param' in ASCII, reversed in localeCompare) + %/&/= escaping
const asciiSp = signOAuthParams({
  a_param: '100%&ok=1',
  A_param: 'upper',
  'k=1&2%3': 'v&1%2',
  shop: 'acme.myshopify.com',
});
assert.equal(await verifyOAuthHmac(asciiSp, SECRET), true);
const wrongLocaleMsg = 'a_param=100%25%26ok=1&A_param=upper&k%3D1%262%253=v%261%252&shop=acme.myshopify.com';
const wrongSp = new URLSearchParams(asciiSp);
wrongSp.set('hmac', crypto.createHmac('sha256', SECRET).update(wrongLocaleMsg, 'utf8').digest('hex'));
assert.equal(await verifyOAuthHmac(wrongSp, SECRET), false);

// Real-code mode OAuth Login-CSRF + timestamp freshness + shop-bound state protection
const prodNoStateSp = signOAuthParams({ code: 'real_code', shop: 'acme.myshopify.com', timestamp: String(now) });
const prodNoStateRes = await call(`/auth/callback?${prodNoStateSp}`, {}, ENV_PROD);
assert.equal(prodNoStateRes.status, 403);
assert((prodNoStateRes.headers.get('set-cookie') || '').includes('ut_oauth_state=;'));
assert((prodNoStateRes.headers.get('set-cookie') || '').includes('Max-Age=0'));

const prodStaleSp = signOAuthParams({ code: 'real_code', shop: 'acme.myshopify.com', state: 'st_good_999', timestamp: '1700000000' });
assert.equal((await call(`/auth/callback?${prodStaleSp}`, { headers: { cookie: 'ut_oauth_state=acme.myshopify.com:st_good_999' } }, ENV_PROD)).status, 401);

// Mutant M4 kill: far-future OAuth timestamp (> +300s skew, +600s headroom) must fail closed on /auth/callback and never auto-redirect on /app
const futureTs = String(Math.floor(Date.now() / 1000) + 600);
const prodFutureSp = signOAuthParams({ code: 'real_code', shop: 'acme.myshopify.com', state: 'st_good_999', timestamp: futureTs });
assert.equal((await call(`/auth/callback?${prodFutureSp}`, { headers: { cookie: 'ut_oauth_state=acme.myshopify.com:st_good_999' } }, ENV_PROD)).status, 401);
const futureAutoSp = signOAuthParams({ shop: 'acme.myshopify.com', timestamp: futureTs });
assert.equal((await call(`/app?${futureAutoSp}`)).status, 200, 'Far-future timestamp hmac must not trigger OAuth redirect');

const prodNoCodeSp = signOAuthParams({ shop: 'acme.myshopify.com', timestamp: String(now) });
assert.equal((await call(`/auth/callback?${prodNoCodeSp}`, {}, ENV_PROD)).status, 400);

const prodStateSp = signOAuthParams({ code: 'real_code', shop: 'acme.myshopify.com', state: 'st_good_999', timestamp: String(now) });
assert.equal((await call(`/auth/callback?${prodStateSp}`, {}, ENV_PROD)).status, 403);
assert.equal((await call(`/auth/callback?${prodStateSp}`, { headers: { cookie: 'ut_oauth_state=acme.myshopify.com:st_wrong_111' } }, ENV_PROD)).status, 403);
assert.equal((await call(`/auth/callback?${prodStateSp}`, { headers: { cookie: 'ut_oauth_state=other.myshopify.com:st_good_999' } }, ENV_PROD)).status, 403);

await withMockFetch(
  async (u) => {
    assert.equal(String(u), 'https://acme.myshopify.com/admin/oauth/access_token');
    return new Response(JSON.stringify({ access_token: 'shpat_live_oauth_token' }), { status: 200 });
  },
  async () => {
    const prodOk = await call(`/auth/callback?${prodStateSp}`, { headers: { cookie: 'ut_oauth_state=acme.myshopify.com:st_good_999' } }, ENV_PROD);
    assert.equal(prodOk.status, 302);
    const setCookies = prodOk.headers.getSetCookie ? prodOk.headers.getSetCookie() : [prodOk.headers.get('set-cookie') || ''];
    const joined = setCookies.join('\n');
    assert(joined.includes('ut_shopify_sess='), 'Expected session cookie on OAuth login');
    assert(joined.includes('ut_oauth_state=;') && joined.includes('Max-Age=0'), 'Expected state cookie cleared on OAuth login');
    const sessVal = readCookie(setCookies.find((c) => c.startsWith('ut_shopify_sess=')).split(';')[0], 'ut_shopify_sess');
    const decodedSess = await openTokenCookie(sessVal, SECRET);
    assert.equal(decodedSess?.shop, 'acme.myshopify.com');
    assert.equal(decodedSess?.accessToken, 'shpat_live_oauth_token');
    assert.equal(typeof decodedSess?.iat, 'number');
  },
);

// 4. App Bridge HS256 Session Token JWT hardening (valid, skew, iss, nbf, alg:none, dest port/userinfo/path)
const validPayload = { aud: API_KEY, dest: 'https://acme.myshopify.com', iss: 'https://acme.myshopify.com/admin', sub: '42', nbf: now - 10, exp: now + 300 };
const validJwt = signTestJwt(validPayload);
const parsedJwt = await verifySessionTokenJwt(validJwt, API_KEY, SECRET, now);
assert.equal(parsedJwt?.shop, 'acme.myshopify.com');
// Trimmed apiKey + exact CLOCK_SKEW_SEC = 10 boundary tests (Mutant #7)
assert.equal((await verifySessionTokenJwtDetailed(validJwt, `  ${API_KEY}  `, SECRET, now)).ok, true);
assert.equal((await verifySessionTokenJwtDetailed(signTestJwt({ ...validPayload, nbf: now + 8 }), API_KEY, SECRET, now)).ok, true);
assert.equal((await verifySessionTokenJwtDetailed(signTestJwt({ ...validPayload, nbf: now + 10 }), API_KEY, SECRET, now)).ok, true);
assert.equal((await verifySessionTokenJwtDetailed(signTestJwt({ ...validPayload, nbf: now + 11 }), API_KEY, SECRET, now)).reason, 'not_yet_valid');
assert.equal((await verifySessionTokenJwtDetailed(signTestJwt({ ...validPayload, exp: now - 8 }), API_KEY, SECRET, now)).ok, true);
assert.equal((await verifySessionTokenJwtDetailed(signTestJwt({ ...validPayload, exp: now - 9 }), API_KEY, SECRET, now)).ok, true);
assert.equal((await verifySessionTokenJwtDetailed(signTestJwt({ ...validPayload, exp: now - 10 }), API_KEY, SECRET, now)).reason, 'expired');
assert.equal((await verifySessionTokenJwtDetailed(signTestJwt({ ...validPayload, exp: now - 11 }), API_KEY, SECRET, now)).reason, 'expired');
// Negative controls
assert.equal(await verifySessionTokenJwt(validJwt + 'x', API_KEY, SECRET, now), null);
assert.equal(await verifySessionTokenJwt(signTestJwt({ ...validPayload, aud: 'other' }), API_KEY, SECRET, now), null);
assert.equal(await verifySessionTokenJwt(signTestJwt({ ...validPayload, exp: now - 60 }), API_KEY, SECRET, now), null);
assert.equal((await verifySessionTokenJwtDetailed(signTestJwt({ ...validPayload, nbf: now + 30 }), API_KEY, SECRET, now)).reason, 'not_yet_valid');
assert.equal((await verifySessionTokenJwtDetailed(signTestJwt({ ...validPayload, nbf: '1700000000' }), API_KEY, SECRET, now)).reason, 'invalid_nbf');
assert.equal((await verifySessionTokenJwtDetailed(signTestJwt({ ...validPayload, nbf: null }), API_KEY, SECRET, now)).reason, 'invalid_nbf');
assert.equal((await verifySessionTokenJwtDetailed(signTestJwt(validPayload, SECRET, { alg: 'none', typ: 'JWT' }), API_KEY, SECRET, now)).reason, 'unsupported_alg');
assert.equal((await verifySessionTokenJwtDetailed(`${validJwt.split('.')[0]}.${validJwt.split('.')[1]}.`, API_KEY, SECRET, now)).reason, 'malformed_jwt');
assert.equal((await verifySessionTokenJwtDetailed(signTestJwt({ ...validPayload, iss: 'https://evil.myshopify.com/admin' }), API_KEY, SECRET, now)).reason, 'invalid_iss');
assert.equal((await verifySessionTokenJwtDetailed(signTestJwt({ ...validPayload, iss: 'http://acme.myshopify.com/admin' }), API_KEY, SECRET, now)).reason, 'invalid_iss');
assert.equal((await verifySessionTokenJwtDetailed(signTestJwt({ ...validPayload, iss: 'https://acme.myshopify.com:8443/admin' }), API_KEY, SECRET, now)).reason, 'invalid_iss');
assert.equal((await verifySessionTokenJwtDetailed(signTestJwt({ ...validPayload, iss: 'https://u:p@acme.myshopify.com/admin' }), API_KEY, SECRET, now)).reason, 'invalid_iss');
assert.equal((await verifySessionTokenJwtDetailed(signTestJwt({ ...validPayload, iss: '' }), API_KEY, SECRET, now)).reason, 'invalid_iss');
assert.equal((await verifySessionTokenJwtDetailed(signTestJwt({ ...validPayload, dest: 'https://acme.myshopify.com:8443' }), API_KEY, SECRET, now)).reason, 'invalid_dest');
assert.equal((await verifySessionTokenJwtDetailed(signTestJwt({ ...validPayload, dest: 'https://acme.myshopify.com:443' }), API_KEY, SECRET, now)).reason, 'invalid_dest');
assert.equal((await verifySessionTokenJwtDetailed(signTestJwt({ ...validPayload, dest: 'https://user:pass@acme.myshopify.com' }), API_KEY, SECRET, now)).reason, 'invalid_dest');
assert.equal((await verifySessionTokenJwtDetailed(signTestJwt({ ...validPayload, dest: 'https://acme.myshopify.com/admin' }), API_KEY, SECRET, now)).reason, 'invalid_dest');

assert.equal((await call('/api/session-check')).status, 401);
const scOk = await call('/api/session-check', { headers: { authorization: `Bearer ${validJwt}` } });
assert.equal(scOk.status, 200);
assert.equal((await scOk.json()).shop, 'acme.myshopify.com');

// 5. AES-GCM Sealed Token Cookie round-trip, tamper, malformed %ZZ no-500, and stale/cross-shop cookie trap on /app
const sealed = await sealTokenCookie({ shop: 'acme.myshopify.com', accessToken: 'shpat_demo_123', iat: now, exp: now + 600 }, SECRET);
const opened = await openTokenCookie(sealed, SECRET, now);
assert.equal(opened?.accessToken, 'shpat_demo_123');
assert.equal(await openTokenCookie(sealed.slice(0, -2) + 'aa', SECRET, now), null);

// Malformed Cookie percent-encoding must NEVER throw URIError 500
assert.equal(readCookie('ut_shopify_sess=%ZZ', 'ut_shopify_sess'), '');
assert.equal((await call('/app?shop=acme.myshopify.com&embedded=1', { headers: { cookie: 'ut_shopify_sess=%ZZ' } })).status, 200);
assert.equal((await call('/api/billing/status?shop=acme.myshopify.com', { headers: { cookie: 'ut_shopify_sess=%ZZ' } })).status, 200);
assert.equal((await call('/api/billing/subscribe', { method: 'POST', headers: { cookie: 'ut_shopify_sess=%ZZ' } })).status, 401);

// Stale / cross-shop cookie trap on /app with verified OAuth HMAC, plus forged HMAC preserving valid session
const otherShopCookie = await sealTokenCookie({ shop: 'other.myshopify.com', accessToken: 'shpat_other', iat: now, exp: now + 600 }, SECRET);
const staleCookie = await sealTokenCookie({ shop: 'acme.myshopify.com', accessToken: 'shpat_old', iat: now - 600, exp: now + 600 }, SECRET);
const validTrapSp = signOAuthParams({ shop: 'acme.myshopify.com', timestamp: String(now) });
assert.equal((await call(`/app?${validTrapSp}`, { headers: { cookie: `ut_shopify_sess=${encodeURIComponent(otherShopCookie)}` } })).status, 302);
assert.equal((await call(`/app?${validTrapSp}`, { headers: { cookie: `ut_shopify_sess=${encodeURIComponent(staleCookie)}` } })).status, 302);
assert.equal((await call(`/app?${validTrapSp}`, { headers: { cookie: `ut_shopify_sess=${encodeURIComponent(sealed)}` } })).status, 200);
// Exact cookie freshness boundary (Mutant #7): reqTs === opened.iat + 5 preserves session, reqTs === opened.iat + 6 triggers OAuth re-auth
const exactEdgeKeepCookie = await sealTokenCookie({ shop: 'acme.myshopify.com', accessToken: 'shpat_edge5', iat: now - 5, exp: now + 600 }, SECRET);
const exactEdgeReauthCookie = await sealTokenCookie({ shop: 'acme.myshopify.com', accessToken: 'shpat_edge6', iat: now - 6, exp: now + 600 }, SECRET);
for (const entryPath of ['/', '/app']) {
  const keepRes = await call(`${entryPath}?${validTrapSp}`, { headers: { cookie: `ut_shopify_sess=${encodeURIComponent(exactEdgeKeepCookie)}` } });
  assert.equal(keepRes.status, 200, `${entryPath}: reqTs === opened.iat + 5 must preserve session`);
  assert.equal(keepRes.headers.get('location'), null);
  assert.equal(keepRes.headers.get('set-cookie'), null);
  const reauthRes = await call(`${entryPath}?${validTrapSp}`, { headers: { cookie: `ut_shopify_sess=${encodeURIComponent(exactEdgeReauthCookie)}` } });
  assert.equal(reauthRes.status, 302, `${entryPath}: reqTs === opened.iat + 6 must trigger OAuth re-auth`);
  assert.match(reauthRes.headers.get('location') || '', /^https:\/\/acme\.myshopify\.com\/admin\/oauth\/authorize\?/);
  assert.match(reauthRes.headers.get('set-cookie') || '', /ut_oauth_state=/);
}
const forgedOnValidSess = await call(`/?shop=acme.myshopify.com&hmac=forged1234&timestamp=${now + 999}`, {
  headers: { cookie: `ut_shopify_sess=${encodeURIComponent(sealed)}` },
});
assert.equal(forgedOnValidSess.status, 200, 'Forged hmac on GET / must preserve valid session without redirecting');
assert.equal(forgedOnValidSess.headers.get('set-cookie'), null);

// 6. GTIN recall matching (plus placeholder brand ignore), Billing auth/status/mocked subscriptions, token-exchange dedup & SSRF guard
const gtMatches = matchCatalogRecalls(
  [
    { id: 'gid://shopify/Product/1', title: 'Kids Bottle', vendor: 'Test', variants: [{ barcode: '3760123456789', sku: 'KB-1' }] },
    { id: 'gid://shopify/Product/2', title: 'Generic Unknown Mug', vendor: 'Sans marque', variants: [{ barcode: '', sku: 'M-1' }] },
  ],
  [
    { source: 'FR_RAPPELCONSO', reference: '2026-11-001', brand: 'Sans marque', product: 'Bottle', gtin: '3760123456789', official_url: 'https://rappel.conso.gouv.fr/1' },
    { source: 'FR_RAPPELCONSO', reference: '2026-11-002', brand: 'Generic', product: 'Random', gtin: '', official_url: 'https://rappel.conso.gouv.fr/2' },
    { source: 'US_CPSC', reference: '2026-11-003', brand: 'Unknown', product: 'Random', gtin: '', official_url: 'https://cpsc.gov/3' },
  ],
);
assert.equal(gtMatches.length, 1);
assert(gtMatches[0].match_reason.includes('GTIN Match'));

const bill = await (await call('/api/billing-preview')).json();
assert(bill.query.includes('appSubscriptionCreate') && bill.variables.price === 14);
assert.equal((await call('/api/billing/subscribe', { method: 'POST' })).status, 401);
const subManaged = await call('/api/billing/subscribe', { method: 'POST', headers: { authorization: `Bearer ${validJwt}` } });
assert.equal(subManaged.status, 200);
const subJson = await subManaged.json();
assert.equal(subJson.billing_mode, 'shopify_managed_pricing');
assert.equal(subJson.confirmationUrl, 'https://admin.shopify.com/store/acme/charges/ultrathink-geo-recall-shield/pricing_plans');
// Cookie-only /api/billing/subscribe works too
assert.equal((await call('/api/billing/subscribe', { method: 'POST', headers: { cookie: `ut_shopify_sess=${encodeURIComponent(sealed)}` } })).status, 200);

const billStatus = await (await call('/api/billing/status?shop=acme.myshopify.com')).json();
assert.equal(billStatus.authenticated, false);
assert.equal(billStatus.managed_pricing_url, 'https://admin.shopify.com/store/acme/charges/ultrathink-geo-recall-shield/pricing_plans');
assert(html.includes('https://admin.shopify.com/store/acme/charges/ultrathink-geo-recall-shield/pricing_plans'));
assert(html.includes('Switch / Downgrade to Free'));
assert(!html.includes('alert('));

// Mocked fetchActiveAppSubscriptions (ACTIVE Pro with usage item first, ANNUAL non-USD, missing status, GraphQL errors, empty post-reinstall)
await withMockFetch(
  async (_u, init) => {
    const tok = init?.headers?.['x-shopify-access-token'];
    if (tok === 'pro_active') {
      return new Response(JSON.stringify({
        data: {
          currentAppInstallation: {
            activeSubscriptions: [{
              id: 'gid://shopify/AppSubscription/1',
              name: 'Pro Plan',
              status: 'ACTIVE',
              lineItems: [
                { plan: { pricingDetails: {} } },
                { plan: { pricingDetails: { price: { amount: '14.0', currencyCode: 'USD' }, interval: 'EVERY_30_DAYS' } } },
              ],
            }],
          },
        },
      }), { status: 200 });
    }
    if (tok === 'pro_annual_eur') {
      return new Response(JSON.stringify({
        data: {
          currentAppInstallation: {
            activeSubscriptions: [{
              id: 'gid://shopify/AppSubscription/2',
              name: 'Pro Annual',
              status: 'ACTIVE',
              lineItems: [{ plan: { pricingDetails: { price: { amount: '120.00', currencyCode: 'EUR' }, interval: 'ANNUAL' } } }],
            }],
          },
        },
      }), { status: 200 });
    }
    if (tok === 'missing_status') {
      return new Response(JSON.stringify({
        data: {
          currentAppInstallation: {
            activeSubscriptions: [{
              id: 'gid://shopify/AppSubscription/3',
              name: 'Pro Plan',
              lineItems: [{ plan: { pricingDetails: { price: { amount: '14.00', currencyCode: 'USD' }, interval: 'EVERY_30_DAYS' } } }],
            }],
          },
        },
      }), { status: 200 });
    }
    if (tok === 'gql_errors') {
      return new Response(JSON.stringify({ errors: [{ message: 'Access denied' }] }), { status: 200 });
    }
    if (tok === 'revoked_401') {
      return new Response('Unauthorized', { status: 401 });
    }
    return new Response(JSON.stringify({ data: { currentAppInstallation: { activeSubscriptions: [] } } }), { status: 200 });
  },
  async () => {
    const proRes = await fetchActiveAppSubscriptions('acme.myshopify.com', 'pro_active');
    assert.equal(proRes.is_pro, true);
    assert.equal(proRes.current_plan, 'Pro Plan ($14.00/mo)');

    const annualRes = await fetchActiveAppSubscriptions('acme.myshopify.com', 'pro_annual_eur');
    assert.equal(annualRes.is_pro, true);
    assert.equal(annualRes.current_plan, 'Pro Annual (EUR 120.00/yr)');

    const noStatusRes = await fetchActiveAppSubscriptions('acme.myshopify.com', 'missing_status');
    assert.equal(noStatusRes.is_pro, false);
    assert.equal(noStatusRes.active_subscriptions[0].status, '');

    await assert.rejects(() => fetchActiveAppSubscriptions('acme.myshopify.com', 'gql_errors'), /GraphQL error/);

    const emptyRes = await fetchActiveAppSubscriptions('acme.myshopify.com', 'empty_reinstall');
    assert.equal(emptyRes.is_pro, false);
    assert.equal(emptyRes.current_plan, 'Free Starter ($0/mo)');

    // Revoked oauth_cookie on /api/billing/status clears ut_shopify_sess (Max-Age=0) and sets authenticated: false
    const revokedCookie = await sealTokenCookie({ shop: 'acme.myshopify.com', accessToken: 'revoked_401', iat: now, exp: now + 600 }, SECRET);
    const revResp = await call('/api/billing/status?shop=acme.myshopify.com', {
      headers: { cookie: `ut_shopify_sess=${encodeURIComponent(revokedCookie)}` },
    });
    assert.equal(revResp.status, 200);
    assert((revResp.headers.get('set-cookie') || '').includes('ut_shopify_sess=;') && (revResp.headers.get('set-cookie') || '').includes('Max-Age=0'));
    const revJson = await revResp.json();
    assert.equal(revJson.authenticated, false);
    assert.equal(revJson.is_pro, false);
  },
);

// Token-exchange in-isolate cache reuses resolved token across sequential Bearer requests (no cross-request pending Promise)
let tokenExchangeCalls = 0;
await withMockFetch(
  async (u) => {
    const s = String(u);
    if (s.endsWith('/admin/oauth/access_token')) {
      tokenExchangeCalls++;
      return new Response(JSON.stringify({ access_token: 'shpat_cached_1' }), { status: 200 });
    }
    if (s.includes('/graphql.json')) {
      return new Response(JSON.stringify({
        data: {
          currentAppInstallation: {
            activeSubscriptions: [{
              id: 'gid://shopify/AppSubscription/9',
              name: 'Pro Plan',
              status: 'ACTIVE',
              lineItems: [{ plan: { pricingDetails: { price: { amount: '14.00', currencyCode: 'USD' }, interval: 'EVERY_30_DAYS' } } }],
            }],
          },
          products: { edges: [] },
        },
      }), { status: 200 });
    }
    return new Response('', { status: 404 });
  },
  async () => {
    const b1 = await call('/api/billing/status', { headers: { authorization: `Bearer ${validJwt}` } });
    const b2 = await call('/api/billing/status', { headers: { authorization: `Bearer ${validJwt}` } });
    assert.equal(tokenExchangeCalls, 1, `Expected 1 token exchange call, got ${tokenExchangeCalls}`);
    const j1 = await b1.json();
    const j2 = await b2.json();
    assert.equal(j1.authenticated, true);
    assert.equal(j1.is_pro, true);
    assert.equal(j2.authenticated, true);
  },
);

// SSRF domain hardening
for (const badHost of ['169.254.169.254', 'foo.localhost', 'router.lan', '1.0.0.127.in-addr.arpa', 'eurocompliancestudio.com', 'app.eurocompliancestudio.com']) {
  assert.equal((await call(`/api/scan?shop=${encodeURIComponent(badHost)}`)).status, 400, `Expected 400 for ${badHost}`);
}

// 7. Static proof & demo endpoints (HEAD/GET 200, deterministic caches.default + ETag 304, sitemap cap=25, recall cache, live scan)
const proofHead = await call('/proof-billing.png', { method: 'HEAD' });
assert.equal(proofHead.status, 200);
assert.equal(proofHead.headers.get('content-type'), 'image/png');
assert.equal(proofHead.headers.get('x-robots-tag'), 'noindex');
assert.equal(proofHead.headers.get('strict-transport-security'), 'max-age=31536000; includeSubDomains');
assert.equal(proofHead.headers.get('permissions-policy'), 'camera=(), microphone=(), geolocation=()');
assert((proofHead.headers.get('cache-control') || '').includes('stale-while-revalidate=86400'));
const proofGet = await call('/proof-billing.png', { method: 'GET' });
assert.equal(proofGet.status, 200);
assert.equal(proofGet.headers.get('content-type'), 'image/png');
assert.equal(proofGet.headers.get('x-robots-tag'), 'noindex');
const pngMagic = new Uint8Array(await proofGet.arrayBuffer()).slice(0, 4);
assert.deepEqual([...pngMagic], [0x89, 0x50, 0x4e, 0x47], 'Expected real PNG bytes from /proof-billing.png');
const demoHead = await call('/demo.mp4', { method: 'HEAD' });
assert.equal(demoHead.status, 200);
assert.equal(demoHead.headers.get('content-type'), 'video/mp4');
assert.equal(demoHead.headers.get('strict-transport-security'), 'max-age=31536000; includeSubDomains');

// Deterministic edge-cache + ETag 304 test for /proof-billing.png using mocked caches.default
{
  const cacheStore = new Map();
  const waitPromises = [];
  const origCaches = globalThis.caches;
  globalThis.caches = {
    default: {
      async match(req) { const r = cacheStore.get(req.url); return r ? r.clone() : undefined; },
      async put(req, resp) { cacheStore.set(req.url, resp.clone()); },
    },
  };
  let upstreamHits = 0;
  try {
    await withMockFetch(
      async () => {
        upstreamHits++;
        return new Response(new Uint8Array([0x89, 0x50, 0x4e, 0x47]), {
          status: 200,
          headers: { etag: '"proof-etag-v1"', 'content-length': '4' },
        });
      },
      async () => {
        const ctx = { waitUntil: (p) => waitPromises.push(p) };
        const r1 = await call('/proof-billing.png', { method: 'GET' }, ENV, ctx);
        assert.equal(r1.status, 200);
        assert.equal(r1.headers.get('etag'), '"proof-etag-v1"');
        assert.equal(r1.headers.get('content-length'), '4');
        await Promise.all(waitPromises);
        const r2 = await call('/proof-billing.png', { method: 'GET' }, ENV, ctx);
        assert.equal(r2.status, 200);
        assert.equal(upstreamHits, 1, 'Second GET must be served from caches.default without hitting upstream');
        const r3 = await call('/proof-billing.png', { method: 'GET', headers: { 'if-none-match': '"proof-etag-v1"' } }, ENV, ctx);
        assert.equal(r3.status, 304);
        assert.equal(upstreamHits, 1);
      },
    );
  } finally {
    globalThis.caches = origCaches;
  }
}

// Mutant #8: /proof-billing.png & /demo.mp4 with omitted Content-Length or Content-Length > maxCacheBytes must NEVER call caches.default.put
{
  const origCaches = globalThis.caches;
  let putCalls = 0;
  globalThis.caches = {
    default: {
      async match() { return undefined; },
      async put() { putCalls++; },
    },
  };
  try {
    for (const assetPath of ['/proof-billing.png', '/demo.mp4']) {
      for (const headers of [{}, { 'content-length': '10000000' }, { 'content-length': '0' }]) {
        putCalls = 0;
        const waitPromises = [];
        await withMockFetch(
          async () => new Response('stream-payload', { status: 200, headers }),
          async () => {
            const r = await call(assetPath, { method: 'GET' }, ENV, { waitUntil: (p) => waitPromises.push(p) });
            assert.equal(r.status, 200);
            assert.equal(await r.text(), 'stream-payload');
            await Promise.all(waitPromises);
            assert.equal(putCalls, 0, `${assetPath} with headers=${JSON.stringify(headers)} must NOT call caches.default.put`);
          },
        );
      }
      // Positive control: valid small explicit Content-Length IS cached
      putCalls = 0;
      const waitPromises = [];
      await withMockFetch(
        async () => new Response('ok12', { status: 200, headers: { 'content-length': '4' } }),
        async () => {
          const r = await call(assetPath, { method: 'GET' }, ENV, { waitUntil: (p) => waitPromises.push(p) });
          assert.equal(r.status, 200);
          await Promise.all(waitPromises);
          assert.equal(putCalls, 1, `${assetPath} with valid explicit content-length: 4 must populate caches.default`);
        },
      );
    }
  } finally {
    globalThis.caches = origCaches;
  }
}

// Live Storefront Scan (colourpop.com + live FR RappelConso & US CPSC recalls) + isolate recall cache hit check
const scan = await (await call('/api/scan?shop=colourpop.com')).json();
assert(scan.products_scanned >= 5, `Expected live Shopify products, got ${scan.products_scanned}`);
assert(scan.global_recalls_checked >= 5, `Expected live recall checks, got ${scan.global_recalls_checked}`);
assert(scan.generated_llms_txt.includes('# colourpop.com'));

// Mocked sitemap fallback (40 URLs -> capped at 25) + verifies warm isolate recall cache makes 0 recall API fetches
let recallApiHits = 0;
await withMockFetch(
  async (u) => {
    const s = String(u);
    if (s.includes('economie.gouv.fr') || s.includes('saferproducts.gov')) {
      recallApiHits++;
      return new Response('[]', { status: 200 });
    }
    if (s.endsWith('/sitemap_products_1.xml')) {
      const urls = Array.from({ length: 40 }, (_, i) => `<url><loc>https://demo-sitemap.example/products/item-${i}</loc><image:title>Item ${i}</image:title></url>`).join('');
      return new Response(`<urlset><url><loc>https://demo-sitemap.example/</loc></url>${urls}</urlset>`, { status: 200 });
    }
    return new Response('', { status: 404 });
  },
  async () => {
    const smScan = await (await call('/api/scan?shop=demo-sitemap.example')).json();
    assert.equal(smScan.catalog_source, 'sitemap_products_xml');
    assert.equal(smScan.products_scanned, 25, 'Sitemap parser must cap at 25 product matches');
    assert.equal(recallApiHits, 0, 'Warm 5-min recall memory cache should avoid re-fetching recall feeds');
    assert(smScan.global_recalls_checked >= 5);
  },
);

console.log(`PASS Shopify GEO & Recall Shield v${pkg.version} (${LIVE_NETWORK ? 'LIVE' : 'OFFLINE'}): CSP+HSTS+CORS+COOP+Allow405+SEO=PASS, AppBridge=PASS, ManagedPricing=PASS, JWT+AESGCM+CSRF=PASS, GDPR=200/401/405/413, GTINMatch=PASS, BillingAuth+SubMocks=PASS, StaticCache=200/304, SitemapCap=25, StoreScan=${scan.products_scanned} products, Recalls=${scan.global_recalls_checked}`);
