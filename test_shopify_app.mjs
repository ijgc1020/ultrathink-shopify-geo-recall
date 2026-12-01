/** High-power HMAC, GDPR webhook, billing, and live storefront scan test suite for Shopify GEO & Recall Shield. */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import worker from './src/index.js';

const BASE = 'https://ultrathink-shopify-geo-recall.ijgc1020pr.workers.dev';
const SECRET = 'test_shopify_secret_key_2026';
const ENV = { SHOPIFY_API_KEY: 'test_client_id', SHOPIFY_API_SECRET: SECRET, ULTRATHINK_API_BASE: 'https://ultrathink-api-gateway.ijgc1020pr.workers.dev', PRO_PRICE_USD: '14.00', TRIAL_DAYS: '7' };

async function call(path, init = {}) {
  return worker.fetch(new Request(`${BASE}${path}`, init), ENV, {});
}

// 1. Health & Embedded HTML syntax check
const h = await (await call('/health')).json();
assert.equal(h.status, 'ok');
assert.equal(h.billing_usd, '14.00');
const html = await (await call('/app')).text();
assert(html.includes('function esc('));
new Function(html.match(/<script>([\s\S]*?)<\/script>/)[1]);

// 2. Mandatory GDPR Compliance Webhook HMAC verification (401 bad/missing -> 200 valid!)
const payload = JSON.stringify({ shop_id: 123, shop_domain: 'acme.myshopify.com' });
assert.equal((await call('/webhooks/compliance', { method: 'POST', body: payload })).status, 401);
assert.equal((await call('/webhooks/compliance', { method: 'POST', headers: { 'x-shopify-hmac-sha256': 'ZmFrZQ==' }, body: payload })).status, 401);
const goodHmac = crypto.createHmac('sha256', SECRET).update(payload, 'utf8').digest('base64');
const whOk = await call('/webhooks/compliance', {
  method: 'POST',
  headers: { 'x-shopify-hmac-sha256': goodHmac, 'x-shopify-topic': 'customers/redact' },
  body: payload,
});
assert.equal(whOk.status, 200);
assert.equal((await whOk.json()).pii_stored, false);

// 3. Shopify OAuth HMAC verification & shop domain allowlist
assert.equal((await call('/auth?shop=evil.com')).status, 400);
assert.equal((await call('/auth/callback?shop=acme.myshopify.com&code=123&hmac=deadbeef')).status, 401);
const oauthMsg = 'code=abc123&shop=acme.myshopify.com&timestamp=1700000000';
const oauthHmac = crypto.createHmac('sha256', SECRET).update(oauthMsg, 'utf8').digest('hex');
assert.equal((await call(`/auth/callback?${oauthMsg}&hmac=${oauthHmac}`)).status, 200);

// 4. Billing GraphQL payload & SSRF domain guard on /api/scan
const bill = await (await call('/api/billing-preview')).json();
assert(bill.query.includes('appSubscriptionCreate') && bill.variables.price === 14);
assert.equal((await call('/api/scan?shop=169.254.169.254')).status, 400);

// 5. Live Shopify Storefront Scan (colourpop.com + live Edge /v1/global-recalls!)
const scan = await (await call('/api/scan?shop=colourpop.com')).json();
assert(scan.products_scanned >= 5, `Expected live Shopify products, got ${scan.products_scanned}`);
assert(scan.global_recalls_checked >= 5, `Expected live recall checks, got ${scan.global_recalls_checked}`);
assert(scan.generated_llms_txt.includes('# colourpop.com'));

console.log(`PASS Shopify GEO & Recall Shield App Suite: HMAC=PASS, GDPR=200/401, Billing=$14/mo, LiveScan(colourpop.com)=${scan.products_scanned} SKUs, RecallsChecked=${scan.global_recalls_checked}`);
