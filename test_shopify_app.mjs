/** High-power HMAC, App Bridge JWT, AES-GCM cookie, GDPR webhook, billing, GTIN recall, and live scan tests. */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import worker from './src/index.js';
import * as recallGeo from './src/recall_geo.js';
import { fetchActiveAppSubscriptions, matchCatalogRecalls } from './src/recall_geo.js';
import {
  isValidShopDomain,
  openTokenCookie,
  readCookie,
  sealTokenCookie,
  timingSafeEqualStrings,
  verifyOAuthHmac,
  verifySessionTokenJwt,
  verifySessionTokenJwtDetailed,
} from './src/shopify_crypto.js';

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

// 1. Health, Embedded CSP frame-ancestors, Security Headers, App Bridge meta, and JS syntax check
const hResp = await call('/health');
assert.equal(hResp.headers.get('cache-control'), 'no-store');
assert.equal(hResp.headers.get('x-content-type-options'), 'nosniff');
assert.equal(hResp.headers.get('referrer-policy'), 'strict-origin-when-cross-origin');
const h = await hResp.json();
assert.equal(h.status, 'ok');
assert.equal(h.domain, 'app.eurocompliancestudio.com');
assert.equal('createProSubscription' in recallGeo, false, 'Dead createProSubscription must be removed');

// Top-level Shopify install with hmac + shop (not embedded, no session) immediately redirects to OAuth!
const autoAuth = await call('/app?shop=acme.myshopify.com&hmac=abcd1234&timestamp=1700000000');
assert.equal(autoAuth.status, 302);
assert((autoAuth.headers.get('location') || '').startsWith('https://acme.myshopify.com/admin/oauth/authorize?'));
assert.equal(autoAuth.headers.get('cache-control'), 'no-store');

const appResp = await call('/app?shop=acme.myshopify.com&embedded=1');
assert.equal(appResp.headers.get('content-security-policy'), 'frame-ancestors https://acme.myshopify.com https://admin.shopify.com;');
assert.equal(appResp.headers.get('x-frame-options'), null, 'Embedded HTML must NEVER send X-Frame-Options');
assert.equal(appResp.headers.get('x-content-type-options'), 'nosniff');
assert.equal(appResp.headers.get('referrer-policy'), 'strict-origin-when-cross-origin');
const html = await appResp.text();
assert(html.includes(`name="shopify-api-key" content="${API_KEY}"`));
assert(html.includes('cdn.shopify.com/shopifycloud/app-bridge.js'));
assert(html.includes("await fetch('/api/session-check')"));
assert(html.includes('https://eurocompliancestudio.com/privacy'));
assert(html.includes('(!r.ok || !d?.authenticated) && headers.Authorization'));
assert(html.includes('URL.revokeObjectURL'));
assert(html.includes('authenticatedShop'));
const scriptSrc = html.match(/<script>([\s\S]*?)<\/script>/)[1];
new Function(scriptSrc);
// Execute client esc() + syncPricingLinks() guards directly to verify XSS & open-redirect protection
const mockEls = { upgradeTopBtn: { href: '', setAttribute(k, v) { this[k] = v; } } };
const clientCheck = new Function('document', 'window', `${scriptSrc}\nreturn { esc, syncPricingLinks, getUrl: () => managedPricingUrl };`)(
  { getElementById: (id) => mockEls[id] || null },
  { addEventListener() {} },
);
assert.equal(clientCheck.esc(`a'b"<>&`), 'a&#39;b&quot;&lt;&gt;&amp;');
const initialUrl = clientCheck.getUrl();
clientCheck.syncPricingLinks('javascript:alert(1)');
clientCheck.syncPricingLinks('https://evil.com/charges/x/pricing_plans');
assert.equal(clientCheck.getUrl(), initialUrl, 'Non-Shopify URLs must be rejected by syncPricingLinks');
clientCheck.syncPricingLinks('https://admin.shopify.com/store/demo/charges/ultrathink-geo-recall-shield/pricing_plans');
assert.equal(mockEls.upgradeTopBtn.href, 'https://admin.shopify.com/store/demo/charges/ultrathink-geo-recall-shield/pricing_plans');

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
assert.equal(timingSafeEqualStrings('abc123', 'abc123'), true);
assert.equal(timingSafeEqualStrings('abc123', 'abc124'), false);
assert.equal(timingSafeEqualStrings('abc', 'abcd'), false);

assert.equal((await call('/auth?shop=evil.com')).status, 400);
assert.equal((await call('/auth?shop=acme.myshopify.com%0d%0a')).status, 400);
assert.equal((await call('/auth?shop=acme.myshopify.com%0d%0aLocation:https://evil.com')).status, 400);
const crlfAppResp = await call('/app?shop=acme.myshopify.com%0d%0aX-Injected:1&embedded=1');
assert.equal(crlfAppResp.headers.get('content-security-policy'), 'frame-ancestors https://admin.shopify.com;');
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

// Real-code mode OAuth Login-CSRF protection (requires BOTH cookieState and reqState equal + clears cookie)
const prodNoStateSp = signOAuthParams({ code: 'real_code', shop: 'acme.myshopify.com', timestamp: '1700000000' });
const prodNoStateRes = await call(`/auth/callback?${prodNoStateSp}`, {}, ENV_PROD);
assert.equal(prodNoStateRes.status, 403);
assert((prodNoStateRes.headers.get('set-cookie') || '').includes('ut_oauth_state=;'));
assert((prodNoStateRes.headers.get('set-cookie') || '').includes('Max-Age=0'));

const prodStateSp = signOAuthParams({ code: 'real_code', shop: 'acme.myshopify.com', state: 'st_good_999', timestamp: '1700000000' });
assert.equal((await call(`/auth/callback?${prodStateSp}`, {}, ENV_PROD)).status, 403);
assert.equal((await call(`/auth/callback?${prodStateSp}`, { headers: { cookie: 'ut_oauth_state=st_wrong_111' } }, ENV_PROD)).status, 403);

await withMockFetch(
  async (u) => {
    assert.equal(String(u), 'https://acme.myshopify.com/admin/oauth/access_token');
    return new Response(JSON.stringify({ access_token: 'shpat_live_oauth_token' }), { status: 200 });
  },
  async () => {
    const prodOk = await call(`/auth/callback?${prodStateSp}`, { headers: { cookie: 'ut_oauth_state=st_good_999' } }, ENV_PROD);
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
const now = Math.floor(Date.now() / 1000);
const validPayload = { aud: API_KEY, dest: 'https://acme.myshopify.com', iss: 'https://acme.myshopify.com/admin', sub: '42', nbf: now - 10, exp: now + 300 };
const validJwt = signTestJwt(validPayload);
const parsedJwt = await verifySessionTokenJwt(validJwt, API_KEY, SECRET, now);
assert.equal(parsedJwt?.shop, 'acme.myshopify.com');
// Trimmed apiKey + 10s clock skew positive controls
assert.equal((await verifySessionTokenJwtDetailed(validJwt, `  ${API_KEY}  `, SECRET, now)).ok, true);
assert.equal((await verifySessionTokenJwtDetailed(signTestJwt({ ...validPayload, nbf: now + 8 }), API_KEY, SECRET, now)).ok, true);
assert.equal((await verifySessionTokenJwtDetailed(signTestJwt({ ...validPayload, exp: now - 8 }), API_KEY, SECRET, now)).ok, true);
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

// Stale / cross-shop cookie trap on /app
const otherShopCookie = await sealTokenCookie({ shop: 'other.myshopify.com', accessToken: 'shpat_other', iat: now, exp: now + 600 }, SECRET);
const staleCookie = await sealTokenCookie({ shop: 'acme.myshopify.com', accessToken: 'shpat_old', iat: now - 600, exp: now + 600 }, SECRET);
assert.equal((await call(`/app?shop=acme.myshopify.com&hmac=abcd&timestamp=${now}`, { headers: { cookie: `ut_shopify_sess=${encodeURIComponent(otherShopCookie)}` } })).status, 302);
assert.equal((await call(`/app?shop=acme.myshopify.com&hmac=abcd&timestamp=${now}`, { headers: { cookie: `ut_shopify_sess=${encodeURIComponent(staleCookie)}` } })).status, 302);
assert.equal((await call(`/app?shop=acme.myshopify.com&hmac=abcd&timestamp=${now}`, { headers: { cookie: `ut_shopify_sess=${encodeURIComponent(sealed)}` } })).status, 200);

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

// Token-exchange in-isolate cache deduplicates parallel Bearer requests on page load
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
    const [b1, b2] = await Promise.all([
      call('/api/billing/status', { headers: { authorization: `Bearer ${validJwt}` } }),
      call('/api/billing/status', { headers: { authorization: `Bearer ${validJwt}` } }),
    ]);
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
assert((proofHead.headers.get('cache-control') || '').includes('stale-while-revalidate=86400'));
const proofGet = await call('/proof-billing.png', { method: 'GET' });
assert.equal(proofGet.status, 200);
assert.equal(proofGet.headers.get('content-type'), 'image/png');
const pngMagic = new Uint8Array(await proofGet.arrayBuffer()).slice(0, 4);
assert.deepEqual([...pngMagic], [0x89, 0x50, 0x4e, 0x47], 'Expected real PNG bytes from /proof-billing.png');
const demoHead = await call('/demo.mp4', { method: 'HEAD' });
assert.equal(demoHead.status, 200);
assert.equal(demoHead.headers.get('content-type'), 'video/mp4');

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

console.log(`PASS Shopify GEO & Recall Shield v1.4: CSP+AppBridge=PASS, ManagedPricing=PASS, JWT+AESGCM+CSRF=PASS, GDPR=200/401/405/413, GTINMatch=PASS, BillingAuth+SubMocks=PASS, StaticCache=200/304, SitemapCap=25, LiveScan=${scan.products_scanned} SKUs, Recalls=${scan.global_recalls_checked}`);
