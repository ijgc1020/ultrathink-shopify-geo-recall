/** High-power HMAC, App Bridge JWT, AES-GCM cookie, GDPR webhook, billing, GTIN recall, and live scan tests. */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import worker from './src/index.js';
import { matchCatalogRecalls } from './src/recall_geo.js';
import { openTokenCookie, sealTokenCookie, verifySessionTokenJwt } from './src/shopify_crypto.js';

const BASE = 'https://app.eurocompliancestudio.com';
const SECRET = 'test_shopify_secret_key_2026';
const API_KEY = 'c0e7a4105741812ff095e69ed281f8ab';
const ENV = {
  SHOPIFY_API_KEY: API_KEY,
  SHOPIFY_API_SECRET: SECRET,
  SHOPIFY_TEST_MODE: '1',
  ULTRATHINK_API_BASE: 'https://api.eurocompliancestudio.com',
  PRO_PRICE_USD: '14.00',
  TRIAL_DAYS: '7',
};

function call(path, init = {}) {
  return worker.fetch(new Request(`${BASE}${path}`, init), ENV, {});
}

function signTestJwt(payload, secret = SECRET) {
  const b64u = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  const h = b64u({ alg: 'HS256', typ: 'JWT' });
  const p = b64u(payload);
  const sig = crypto.createHmac('sha256', secret).update(`${h}.${p}`).digest('base64url');
  return `${h}.${p}.${sig}`;
}

// 1. Health, Embedded CSP frame-ancestors, App Bridge meta, and JS syntax check
const h = await (await call('/health')).json();
assert.equal(h.status, 'ok');
assert.equal(h.domain, 'app.eurocompliancestudio.com');
// Top-level Shopify install with hmac + shop (not embedded, no session) immediately redirects to OAuth!
const autoAuth = await call('/app?shop=acme.myshopify.com&hmac=abcd1234&timestamp=1700000000');
assert.equal(autoAuth.status, 302);
assert((autoAuth.headers.get('location') || '').startsWith('https://acme.myshopify.com/admin/oauth/authorize?'));
const appResp = await call('/app?shop=acme.myshopify.com&embedded=1');
assert.equal(appResp.headers.get('content-security-policy'), 'frame-ancestors https://acme.myshopify.com https://admin.shopify.com;');
const html = await appResp.text();
assert(html.includes(`name="shopify-api-key" content="${API_KEY}"`));
assert(html.includes('cdn.shopify.com/shopifycloud/app-bridge.js'));
assert(html.includes('https://eurocompliancestudio.com/privacy'));
new Function(html.match(/<script>([\s\S]*?)<\/script>/)[1]);

// 2. Mandatory GDPR Compliance Webhook HMAC verification (both /webhooks/compliance and /app/webhooks/compliance!)
const payload = JSON.stringify({ shop_id: 123, shop_domain: 'acme.myshopify.com' });
for (const whPath of ['/webhooks/compliance', '/app/webhooks/compliance']) {
  assert.equal((await call(whPath, { method: 'POST', body: payload })).status, 401);
  assert.equal((await call(whPath, { method: 'POST', headers: { 'x-shopify-hmac-sha256': 'ZmFrZQ==' }, body: payload })).status, 401);
  const goodHmac = crypto.createHmac('sha256', SECRET).update(payload, 'utf8').digest('base64');
  const whOk = await call(whPath, {
    method: 'POST',
    headers: { 'x-shopify-hmac-sha256': goodHmac, 'x-shopify-topic': 'customers/redact' },
    body: payload,
  });
  assert.equal(whOk.status, 200);
  assert.equal((await whOk.json()).pii_stored, false);
}

// 3. Shopify OAuth /auth state cookie + HMAC verification & shop domain allowlist
assert.equal((await call('/auth?shop=evil.com')).status, 400);
const authStart = await call('/auth?shop=acme.myshopify.com');
assert.equal(authStart.status, 302);
assert((authStart.headers.get('set-cookie') || '').includes('ut_oauth_state='));
assert.equal((await call('/auth/callback?shop=acme.myshopify.com&code=123&hmac=deadbeef')).status, 401);
const oauthMsg = 'code=abc123&shop=acme.myshopify.com&timestamp=1700000000';
const oauthHmac = crypto.createHmac('sha256', SECRET).update(oauthMsg, 'utf8').digest('hex');
assert.equal((await call(`/auth/callback?${oauthMsg}&hmac=${oauthHmac}`)).status, 200);

// 4. App Bridge HS256 Session Token JWT verification (valid / tampered / wrong aud / expired)
const now = Math.floor(Date.now() / 1000);
const validJwt = signTestJwt({ aud: API_KEY, dest: 'https://acme.myshopify.com', iss: 'https://acme.myshopify.com/admin', sub: '42', nbf: now - 10, exp: now + 300 });
const parsedJwt = await verifySessionTokenJwt(validJwt, API_KEY, SECRET, now);
assert.equal(parsedJwt?.shop, 'acme.myshopify.com');
assert.equal(await verifySessionTokenJwt(validJwt + 'x', API_KEY, SECRET, now), null);
assert.equal(await verifySessionTokenJwt(signTestJwt({ aud: 'other', dest: 'https://acme.myshopify.com', exp: now + 300 }), API_KEY, SECRET, now), null);
assert.equal(await verifySessionTokenJwt(signTestJwt({ aud: API_KEY, dest: 'https://acme.myshopify.com', exp: now - 60 }), API_KEY, SECRET, now), null);
assert.equal((await call('/api/session-check')).status, 401);
const scOk = await call('/api/session-check', { headers: { authorization: `Bearer ${validJwt}` } });
assert.equal(scOk.status, 200);
assert.equal((await scOk.json()).shop, 'acme.myshopify.com');

// 5. AES-GCM Sealed Token Cookie round-trip & tamper detection
const sealed = await sealTokenCookie({ shop: 'acme.myshopify.com', accessToken: 'shpat_demo_123', exp: now + 600 }, SECRET);
const opened = await openTokenCookie(sealed, SECRET, now);
assert.equal(opened?.accessToken, 'shpat_demo_123');
assert.equal(await openTokenCookie(sealed.slice(0, -2) + 'aa', SECRET, now), null);

// 6. Authenticated Admin GTIN barcode recall matching + Billing auth gate + SSRF guard
const gtMatches = matchCatalogRecalls(
  [{ id: 'gid://shopify/Product/1', title: 'Kids Bottle', vendor: 'Test', variants: [{ barcode: '3760123456789', sku: 'KB-1' }] }],
  [{ source: 'FR_RAPPELCONSO', reference: '2026-11-001', brand: 'Other', product: 'Bottle', gtin: '3760123456789', official_url: 'https://rappel.conso.gouv.fr/1' }],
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
const billStatus = await (await call('/api/billing/status?shop=acme.myshopify.com')).json();
assert.equal(billStatus.managed_pricing_url, 'https://admin.shopify.com/store/acme/charges/ultrathink-geo-recall-shield/pricing_plans');
assert(html.includes('https://admin.shopify.com/store/acme/charges/ultrathink-geo-recall-shield/pricing_plans'));
assert(html.includes('Switch / Downgrade to Free'));
assert(!html.includes('alert('));
assert.equal((await call('/api/scan?shop=169.254.169.254')).status, 400);

// 7. Live Storefront Scan (colourpop.com + live FR RappelConso & US CPSC recalls)
const scan = await (await call('/api/scan?shop=colourpop.com')).json();
assert(scan.products_scanned >= 5, `Expected live Shopify products, got ${scan.products_scanned}`);
assert(scan.global_recalls_checked >= 5, `Expected live recall checks, got ${scan.global_recalls_checked}`);
assert(scan.generated_llms_txt.includes('# colourpop.com'));

console.log(`PASS Shopify GEO & Recall Shield v1.3: CSP+AppBridge=PASS, ManagedPricing=PASS, JWT+AESGCM=PASS, GDPR=200/401, GTINMatch=PASS, BillingAuth=401, LiveScan=${scan.products_scanned} SKUs, Recalls=${scan.global_recalls_checked}`);
