import { recallSnapshot } from './recall_feeds.js';
import { renderAppHtml } from './app_view.js';
/** Ultrathink GEO & Recall Shield — Production Cloudflare Worker Shopify App (0% Rev Share <$1M). */

import {
  DEFAULT_APP_HANDLE,
  buildBillingMutation,
  buildManagedPricingUrl,
  exchangeOAuthCode,
  exchangeShopifySessionToken,
  fetchActiveAppSubscriptions,
  scanShopifyStore,
} from './recall_geo.js';
import {
  isValidShopDomain,
  openTokenCookie,
  randomHex,
  readCookie,
  sealTokenCookie,
  sha256Hex,
  timingSafeEqualStrings,
  verifyOAuthHmac,
  verifySessionTokenJwt,
  verifySessionTokenJwtDetailed,
  verifyWebhookHmac,
} from './shopify_crypto.js';

const DEFAULT_CLIENT_ID = 'c0e7a4105741812ff095e69ed281f8ab';
const DEMO_MP4_SOURCE = 'https://raw.githubusercontent.com/ijgc1020/ultrathink-shopify-geo-recall/main/docs/demo_screencast.mp4';
const PROOF_RAW_BASE = 'https://raw.githubusercontent.com/ijgc1020/ultrathink-shopify-geo-recall/main/docs/';
const SESSION_COOKIE_NAME = 'ut_shopify_sess';
const STATE_COOKIE_NAME = 'ut_oauth_state';
const SESSION_TTL_SEC = 3600;
const TOKEN_EXCHANGE_TTL_MS = 50_000;
const MAX_TOKEN_CACHE = 64;
const MAX_WEBHOOK_BYTES = 262_144;
const CLEAR_STATE_COOKIE = `${STATE_COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;
const CLEAR_SESSION_COOKIE = `${SESSION_COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=0`;
const BASE_SEC_HEADERS = {
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  'permissions-policy': 'camera=(), microphone=(), geolocation=()',
};
const ALLOWED_CORS_ORIGINS = new Set([
  'https://app.eurocompliancestudio.com',
  'https://admin.shopify.com',
  'https://eurocompliancestudio.com',
]);
const ROBOTS_TXT = [
  'User-agent: *',
  'Allow: /',
  'Disallow: /app',
  'Disallow: /api/',
  'Disallow: /auth/',
  'Disallow: /webhooks/',
  'Disallow: /proof-billing.png',
  'Sitemap: https://app.eurocompliancestudio.com/sitemap.xml',
  '',
].join('\n');
const SITEMAP_XML = [
  '<?xml version="1.0" encoding="UTF-8"?>',
  '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
  '  <url>',
  '    <loc>https://app.eurocompliancestudio.com/</loc>',
  '  </url>',
  '</urlset>',
  '',
].join('\n');

const tokenExchangeCache = new Map();

function corsHeaders(request) {
  const origin = request?.headers?.get('origin');
  if (origin && ALLOWED_CORS_ORIGINS.has(origin)) {
    return { 'access-control-allow-origin': origin, vary: 'Origin' };
  }
  return { vary: 'Origin' };
}

function json(data, status = 200, extraHeaders = {}, request = null) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      ...BASE_SEC_HEADERS,
      ...corsHeaders(request),
      ...extraHeaders,
    },
  });
}

function normalizeShopParam(raw) {
  const s = String(raw || '');
  if (/[\r\n]/.test(s)) return '';
  return s.trim().toLowerCase();
}

function buildEmbeddedCsp(shopParam) {
  const safeShop = isValidShopDomain(shopParam) ? shopParam.toLowerCase() : '';
  const ancestors = safeShop ? `https://${safeShop} https://admin.shopify.com` : 'https://admin.shopify.com';
  return `frame-ancestors ${ancestors}; base-uri 'self'; object-src 'none'; form-action 'self' https://admin.shopify.com; upgrade-insecure-requests;`;
}

function startOAuthRedirect(origin, shop, clientId) {
  const state = randomHex(16);
  const redirectUri = encodeURIComponent(`${origin}/auth/callback`);
  const target = `https://${shop}/admin/oauth/authorize?client_id=${encodeURIComponent(clientId)}&scope=read_products,read_themes&redirect_uri=${redirectUri}&state=${state}`;
  return new Response(null, {
    status: 302,
    headers: {
      location: target,
      'cache-control': 'no-store',
      ...BASE_SEC_HEADERS,
      'set-cookie': `${STATE_COOKIE_NAME}=${state}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=600`,
    },
  });
}

function etagMatches(ifNoneMatch, etag) {
  if (!ifNoneMatch || !etag) return false;
  if (ifNoneMatch.trim() === '*') return true;
  const clean = (s) => s.trim().replace(/^W\//, '');
  const target = clean(etag);
  return ifNoneMatch.split(',').some((tag) => clean(tag) === target);
}

function parseByteRange(header, total) {
  const m = /^bytes=(.+)$/i.exec(String(header || '').trim());
  if (!m) return 'invalid';
  const spec = m[1].trim();
  if (spec.includes(',')) return 'multi';
  const dash = spec.indexOf('-');
  if (dash === -1) return 'invalid';
  const startStr = spec.slice(0, dash).trim();
  const endStr = spec.slice(dash + 1).trim();
  if (!startStr && !endStr) return 'invalid';
  if (!startStr) {
    if (!/^\d+$/.test(endStr)) return 'invalid';
    const suffix = Number(endStr);
    if (!Number.isSafeInteger(suffix) || suffix <= 0 || total <= 0) return 'invalid';
    return { start: Math.max(0, total - suffix), end: total - 1 };
  }
  if (!/^\d+$/.test(startStr) || (endStr && !/^\d+$/.test(endStr))) return 'invalid';
  const start = Number(startStr);
  const end = endStr ? Math.min(Number(endStr), total - 1) : total - 1;
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start >= total || start > end) return 'invalid';
  return { start, end };
}

async function proxyStaticAsset(request, ctx, cfg) {
  const range = request.headers.get('range');
  const inm = request.headers.get('if-none-match');
  const edgeCache = typeof caches !== 'undefined' && caches?.default ? caches.default : null;
  const cacheKey = edgeCache ? new Request(cfg.cacheUrl, { method: 'GET' }) : null;

  if (edgeCache && cacheKey) {
    try {
      const hit = await edgeCache.match(cacheKey);
      if (hit) {
        if (!range || !cfg.acceptRanges) {
          const is304 = etagMatches(inm, hit.headers.get('etag'));
          if (is304 || request.method === 'HEAD') {
            hit.body?.cancel?.().catch?.(() => {});
            return new Response(null, { status: is304 ? 304 : 200, headers: hit.headers });
          }
          return hit;
        }
        const buf = new Uint8Array(await hit.arrayBuffer());
        const parsed = parseByteRange(range, buf.byteLength);
        if (parsed === 'invalid') {
          return new Response(null, {
            status: 416,
            headers: {
              'content-range': `bytes */${buf.byteLength}`,
              'cache-control': cfg.cacheControl,
              ...BASE_SEC_HEADERS,
              ...(cfg.extraHeaders || {}),
            },
          });
        }
        if (parsed !== 'multi') {
          const slice = buf.subarray(parsed.start, parsed.end + 1);
          const rHeaders = new Headers(hit.headers);
          rHeaders.set('content-range', `bytes ${parsed.start}-${parsed.end}/${buf.byteLength}`);
          rHeaders.set('content-length', String(slice.byteLength));
          return new Response(request.method === 'HEAD' ? null : slice, { status: 206, headers: rHeaders });
        }
      }
    } catch {}
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12000);
  let upstream;
  try {
    upstream = await fetch(cfg.sourceUrl, {
      method: request.method,
      headers: cfg.acceptRanges && range ? { range } : {},
      signal: controller.signal,
    });
  } catch {
    return json({ error: cfg.errorMessage }, cfg.fallbackStatus, cfg.extraHeaders || {}, request);
  } finally {
    clearTimeout(timer);
  }
  if (upstream.status === 416) {
    upstream.body?.cancel?.().catch?.(() => {});
    const cr = upstream.headers.get('content-range');
    return new Response(null, {
      status: 416,
      headers: {
        ...(cr ? { 'content-range': cr } : {}),
        'cache-control': cfg.cacheControl,
        ...BASE_SEC_HEADERS,
        ...(cfg.extraHeaders || {}),
      },
    });
  }
  if (!upstream.ok && upstream.status !== 206) {
    upstream.body?.cancel?.().catch?.(() => {});
    return json({ error: cfg.errorMessage }, cfg.fallbackStatus, cfg.extraHeaders || {}, request);
  }

  const headers = new Headers({
    'content-type': cfg.contentType,
    'cache-control': cfg.cacheControl,
    ...BASE_SEC_HEADERS,
    ...(cfg.extraHeaders || {}),
  });
  if (cfg.acceptRanges) headers.set('accept-ranges', 'bytes');
  if (cfg.contentDisposition) headers.set('content-disposition', cfg.contentDisposition);
  for (const h of ['content-length', 'content-range', 'etag']) {
    const v = upstream.headers.get(h);
    if (v) headers.set(h, v);
  }

  const matched304 = !range && upstream.status === 200 && etagMatches(inm, headers.get('etag'));
  const fullResp = new Response(request.method === 'HEAD' ? null : upstream.body, { status: upstream.status, headers });
  if (edgeCache && cacheKey && request.method === 'GET' && !range && upstream.status === 200) {
    const putPromise = Promise.resolve().then(() => edgeCache.put(cacheKey, matched304 ? fullResp : fullResp.clone())).catch(() => {});
    if (typeof ctx?.waitUntil === 'function') ctx.waitUntil(putPromise);
    else await putPromise;
  } else if (matched304) {
    fullResp.body?.cancel?.().catch?.(() => {});
  }
  return matched304 ? new Response(null, { status: 304, headers }) : fullResp;
}

async function exchangeTokenCached(verified, jwt, apiKey, secret) {
  const now = Date.now();
  const cacheKey = verified.sub ? `${apiKey}|${verified.shop}|${verified.sub}` : `${apiKey}|${verified.shop}|${await sha256Hex(jwt)}`;
  const existing = tokenExchangeCache.get(cacheKey);
  if (existing && existing.expMs > now) {
    tokenExchangeCache.delete(cacheKey);
    tokenExchangeCache.set(cacheKey, existing);
    return { accessToken: existing.token, tokenCacheKey: cacheKey };
  }
  if (existing) tokenExchangeCache.delete(cacheKey);

  const token = await exchangeShopifySessionToken(verified.shop, jwt, apiKey, secret);
  const storedAt = Date.now();
  if (tokenExchangeCache.size >= MAX_TOKEN_CACHE) {
    for (const [k, v] of tokenExchangeCache) {
      if (v.expMs <= storedAt) tokenExchangeCache.delete(k);
    }
    if (tokenExchangeCache.size >= MAX_TOKEN_CACHE) {
      tokenExchangeCache.delete(tokenExchangeCache.keys().next().value);
    }
  }
  tokenExchangeCache.set(cacheKey, { expMs: storedAt + TOKEN_EXCHANGE_TTL_MS, token });
  return { accessToken: token, tokenCacheKey: cacheKey };
}

async function resolveAdminSession(request, env) {
  const apiKey = String(env?.SHOPIFY_API_KEY || DEFAULT_CLIENT_ID).trim();
  const secret = String(env?.SHOPIFY_API_SECRET || '').trim();
  if (!secret) return null;

  const auth = request.headers.get('authorization') || '';
  if (auth.toLowerCase().startsWith('bearer ')) {
    const jwt = auth.slice(7).trim();
    const verified = await verifySessionTokenJwt(jwt, apiKey, secret);
    if (!verified) return { error: 'Invalid Shopify App Bridge session token' };
    try {
      const { accessToken, tokenCacheKey } = await exchangeTokenCached(verified, jwt, apiKey, secret);
      return { shop: verified.shop, accessToken, tokenCacheKey, authMode: 'app_bridge_token_exchange' };
    } catch (err) {
      return { error: err.message };
    }
  }

  const sealed = readCookie(request.headers.get('cookie') || '', SESSION_COOKIE_NAME);
  if (sealed) {
    const opened = await openTokenCookie(sealed, secret);
    if (opened?.shop && opened?.accessToken) {
      return { shop: opened.shop, accessToken: opened.accessToken, authMode: 'oauth_cookie' };
    }
  }
  return null;
}

const APP_HTML_MEMO = new Map();
const HTML_ENC = new TextEncoder();

function renderAppHtmlBytes(clientId, defaultShop = '', managedPricingUrl = buildManagedPricingUrl(defaultShop), appHandle = DEFAULT_APP_HANDLE, includeAppBridge = true, noindex = false) {
  const key = `${clientId}|${defaultShop}|${managedPricingUrl}|${appHandle}|${includeAppBridge ? '1' : '0'}|${noindex ? '1' : '0'}`;
  let bytes = APP_HTML_MEMO.get(key);
  if (bytes) {
    APP_HTML_MEMO.delete(key);
    APP_HTML_MEMO.set(key, bytes);
    return bytes;
  }
  const html = renderAppHtml(clientId, defaultShop, managedPricingUrl, appHandle, includeAppBridge, noindex);
  bytes = HTML_ENC.encode(html);
  if (APP_HTML_MEMO.size >= 64) APP_HTML_MEMO.delete(APP_HTML_MEMO.keys().next().value);
  APP_HTML_MEMO.set(key, bytes);
  return bytes;
}

async function readBoundedBytes(request, maxBytes) {
  if (!request.body || typeof request.body.getReader !== 'function') {
    const buf = new Uint8Array(await request.arrayBuffer());
    return buf.byteLength > maxBytes ? null : buf;
  }
  const reader = request.body.getReader();
  const chunks = [];
  let received = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value?.byteLength) continue;
      received += value.byteLength;
      if (received > maxBytes) {
        await reader.cancel().catch(() => {});
        return null;
      }
      chunks.push(value);
    }
  } catch (err) {
    await reader.cancel().catch(() => {});
    throw err;
  } finally {
    reader.releaseLock?.();
  }
  const merged = new Uint8Array(received);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return merged;
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';
    const clientId = String(env?.SHOPIFY_API_KEY || DEFAULT_CLIENT_ID).trim();
    const apiVersion = env?.SHOPIFY_API_VERSION || '2026-01';
    const appHandle = env?.SHOPIFY_APP_HANDLE || DEFAULT_APP_HANDLE;

    const respond = (data, status = 200, extraHeaders = {}) => json(data, status, extraHeaders, request);

    if (path === '/robots.txt' && (request.method === 'GET' || request.method === 'HEAD')) {
      return new Response(request.method === 'HEAD' ? null : ROBOTS_TXT, {
        headers: {
          'content-type': 'text/plain; charset=utf-8',
          'cache-control': 'public, max-age=3600',
          ...BASE_SEC_HEADERS,
        },
      });
    }
    if (path === '/sitemap.xml' && (request.method === 'GET' || request.method === 'HEAD')) {
      return new Response(request.method === 'HEAD' ? null : SITEMAP_XML, {
        headers: {
          'content-type': 'application/xml; charset=utf-8',
          'cache-control': 'public, max-age=3600',
          ...BASE_SEC_HEADERS,
        },
      });
    }
    if (path === '/health') {
      return respond({
        status: 'ok',
        app: 'ultrathink-shopify-geo-recall',
        version: '1.8.4',
        domain: 'app.eurocompliancestudio.com',
        secret_configured: Boolean(String(env?.SHOPIFY_API_SECRET || '').trim()),
        billing_usd: env?.PRO_PRICE_USD || '14.00',
        rev_share_under_1m: '0%',
      });
    }
    if ((path === '/demo.mp4' || path === '/walkthrough-1.7.mp4') && (request.method === 'GET' || request.method === 'HEAD')) {
      const walkthrough = path === '/walkthrough-1.7.mp4';
      return proxyStaticAsset(request, ctx, {
        cacheUrl: url.origin + path,
        sourceUrl: walkthrough ? PROOF_RAW_BASE + 'walkthrough-1.7.mp4' : DEMO_MP4_SOURCE,
        contentType: 'video/mp4',
        cacheControl: 'public, max-age=86400, stale-while-revalidate=86400',
        acceptRanges: true,
        contentDisposition: walkthrough ? 'inline; filename="GEO-Recall-Shield-1.7.0.mp4"' : 'inline; filename="ultrathink-shopify-demo.mp4"',
        fallbackStatus: 502,
        errorMessage: 'Demo video unavailable',
      });
    }
    if (path === '/proof-billing.png' && (request.method === 'GET' || request.method === 'HEAD')) {
      return proxyStaticAsset(request, ctx, {
        cacheUrl: `${url.origin}/proof-billing.png`,
        sourceUrl: `${PROOF_RAW_BASE}billing_fix_proof.png`,
        contentType: 'image/png',
        cacheControl: 'public, max-age=3600, stale-while-revalidate=86400',
        acceptRanges: false,
        contentDisposition: '',
        fallbackStatus: 404,
        errorMessage: 'Proof image unavailable',
        extraHeaders: { 'x-robots-tag': 'noindex' },
      });
    }
    if (path === '/' || path === '/app' || (path.startsWith('/app/') && !path.startsWith('/app/webhooks/'))) {
      const shopParam = normalizeShopParam(url.searchParams.get('shop'));
      const hasEmbedded = url.searchParams.get('embedded') === '1' || url.searchParams.has('id_token');
      // Shopify Automated Check: top-level install with valid shop + hmac (non-embedded, no valid fresh session for this shop) immediately starts OAuth
      if (isValidShopDomain(shopParam) && url.searchParams.has('hmac') && !hasEmbedded) {
        const secret = String(env?.SHOPIFY_API_SECRET || '').trim();
        const sealedCookie = readCookie(request.headers.get('cookie') || '', SESSION_COOKIE_NAME);
        const opened = sealedCookie && secret ? await openTokenCookie(sealedCookie, secret) : null;
        const rawTs = url.searchParams.get('timestamp');
        const reqTs = rawTs ? Number(rawTs) : 0;
        const freshTs = !rawTs || (Number.isFinite(reqTs) && Number.isFinite(opened?.iat) && reqTs <= opened.iat + 5);
        if (opened?.shop !== shopParam || !freshTs) return startOAuthRedirect(url.origin, shopParam, clientId);
      }
      const safeDefault = /^[a-z0-9.-]+$/i.test(shopParam) ? shopParam : '';
      const managedPricingUrl = buildManagedPricingUrl(shopParam, appHandle);
      const includeAppBridge = path !== '/' || Boolean(shopParam || hasEmbedded || url.searchParams.has('host'));
      const noindex = path !== '/' || url.searchParams.has('shop') || url.searchParams.has('host') || url.searchParams.has('embedded') || url.searchParams.has('id_token');
      return new Response(renderAppHtmlBytes(clientId, safeDefault, managedPricingUrl, appHandle, includeAppBridge, noindex), {
        headers: {
          'content-type': 'text/html; charset=utf-8',
          'cache-control': 'private, no-store',
          'content-security-policy': buildEmbeddedCsp(shopParam),
          ...(noindex ? { 'x-robots-tag': 'noindex, nofollow' } : {}),
          ...BASE_SEC_HEADERS,
        },
      });
    }
    if (path === '/api/session-check' && request.method === 'GET') {
      const auth = request.headers.get('authorization') || '';
      if (!auth.toLowerCase().startsWith('bearer ')) return respond({ error: 'Missing Bearer session token', reason: 'missing_bearer' }, 401);
      const res = await verifySessionTokenJwtDetailed(auth.slice(7).trim(), clientId, env?.SHOPIFY_API_SECRET || '');
      if (!res.ok) return respond({ error: 'Invalid session token', reason: res.reason }, 401);
      return respond({ ok: true, shop: res.shop, auth: 'app_bridge_jwt', managed_pricing_url: buildManagedPricingUrl(res.shop, appHandle) }, 200);
    }
    if (path === '/api/billing/status' && request.method === 'GET') {
      const shopParam = normalizeShopParam(url.searchParams.get('shop'));
      const session = await resolveAdminSession(request, env);
      const shop = session?.shop || (isValidShopDomain(shopParam) ? shopParam : '');
      const base = {
        ok: true,
        authenticated: false,
        shop: shop || null,
        app_handle: appHandle,
        billing_mode: 'shopify_managed_pricing',
        managed_pricing_url: buildManagedPricingUrl(shop, appHandle),
        current_plan: 'Free Starter ($0/mo)',
        is_pro: false,
        active_subscriptions: [],
      };
      if (session?.shop && session?.accessToken) {
        try {
          return respond({ ...base, authenticated: true, shop: session.shop, ...(await fetchActiveAppSubscriptions(session.shop, session.accessToken, apiVersion)) });
        } catch (err) {
          if (err?.status === 401 && session.tokenCacheKey) tokenExchangeCache.delete(session.tokenCacheKey);
          const revoked = session.authMode === 'oauth_cookie' && err?.status === 401;
          return respond({ ...base, authenticated: err?.status !== 401, shop: session.shop, warning: err.message }, 200, revoked ? { 'set-cookie': CLEAR_SESSION_COOKIE } : {});
        }
      }
      return respond(base);
    }
    if (path === '/api/recall-snapshot' && request.method === 'GET') {
      const snapshot = await recallSnapshot(ctx);
      return snapshot.records.length ? respond(snapshot) : respond({
        code: 'RECALL_SOURCES_UNAVAILABLE', error: 'No usable recall notices are available. Try again later.',
      }, 503);
    }
    if (path === '/api/scan' && request.method === 'GET') {
      let session = null;
      try {
        session = await resolveAdminSession(request, env);
        if (session?.error) return respond({ error: session.error }, 401);
        if (url.searchParams.get('scope') === 'admin' && !session?.accessToken) {
          return respond({ error: 'The Admin session ended. Reopen this app in Shopify.' }, 401);
        }
        const shopTarget = session?.shop || url.searchParams.get('shop') || '';
        const after = url.searchParams.get('after') || null;
        if (after) {
          if (!session?.accessToken) return respond({ error: 'Open Shopify Admin to load another page.' }, 401);
          if (after.length > 2048) return respond({ error: 'Invalid catalog page.' }, 400);
          let planRevoked = false;
          const plan = await fetchActiveAppSubscriptions(session.shop, session.accessToken, apiVersion).catch((err) => {
            if (err?.status === 401 && session.tokenCacheKey) tokenExchangeCache.delete(session.tokenCacheKey);
            if (session.authMode === 'oauth_cookie' && err?.status === 401) planRevoked = true;
            return null;
          });
          if (!plan) return respond({ error: 'Could not verify your plan. Try again in Shopify.' }, 503, planRevoked ? { 'set-cookie': CLEAR_SESSION_COOKIE } : {});
          if (!plan.is_pro) return respond({ error: 'Additional catalog pages require an active Pro plan.' }, 403);
        }
        const res = await scanShopifyStore(shopTarget, { accessToken: session?.accessToken, apiVersion, after }, ctx);
        return respond(res, res.catalog_status === 'unavailable' ? 503 : 200);
      } catch (err) {
        if (err?.status === 401 && session?.tokenCacheKey) tokenExchangeCache.delete(session.tokenCacheKey);
        const revoked = session?.authMode === 'oauth_cookie' && err?.status === 401;
        const extra = revoked ? { 'set-cookie': CLEAR_SESSION_COOKIE } : {};
        if (err.code === 'ADMIN_CATALOG_UNAVAILABLE') {
          return respond({ error: err.message, code: err.code, catalog_status: 'unavailable', screening_performed: false }, 503, extra);
        }
        return respond({ error: err.message }, 400, extra);
      }
    }
    if (path === '/api/billing-preview' && request.method === 'GET') {
      return respond(buildBillingMutation(`${url.origin}/app`, env?.PRO_PRICE_USD || '14.00', env?.TRIAL_DAYS || 7), 200);
    }
    if (path === '/api/billing/subscribe' && request.method === 'POST') {
      const secret = String(env?.SHOPIFY_API_SECRET || '').trim();
      const auth = request.headers.get('authorization') || '';
      let shop = '';
      if (auth.toLowerCase().startsWith('bearer ')) {
        const verified = await verifySessionTokenJwt(auth.slice(7).trim(), clientId, secret);
        if (verified?.shop) shop = verified.shop;
      } else {
        const sealed = readCookie(request.headers.get('cookie') || '', SESSION_COOKIE_NAME);
        const opened = sealed && secret ? await openTokenCookie(sealed, secret) : null;
        if (opened?.shop) shop = opened.shop;
      }
      if (!shop) return respond({ error: 'Shopify Admin authentication required for billing' }, 401);
      const managedPricingUrl = buildManagedPricingUrl(shop, appHandle);
      return respond({
        ok: true,
        billing_mode: 'shopify_managed_pricing',
        shop,
        app_handle: appHandle,
        confirmationUrl: managedPricingUrl,
        managed_pricing_url: managedPricingUrl,
      }, 200);
    }
    if (path === '/auth' && request.method === 'GET') {
      const shop = normalizeShopParam(url.searchParams.get('shop'));
      if (!isValidShopDomain(shop)) return respond({ error: 'Invalid .myshopify.com shop domain' }, 400);
      if (!clientId) return respond({ error: 'SHOPIFY_API_KEY not configured' }, 503);
      return startOAuthRedirect(url.origin, shop, clientId);
    }
    if (path === '/auth/callback' && request.method === 'GET') {
      const shop = normalizeShopParam(url.searchParams.get('shop'));
      if (!isValidShopDomain(shop)) return respond({ error: 'Invalid shop domain' }, 400);
      const secret = String(env?.SHOPIFY_API_SECRET || '').trim();
      const ok = await verifyOAuthHmac(url.searchParams, secret);
      if (!ok) return respond({ error: 'Invalid Shopify OAuth HMAC signature' }, 401);
      const reqState = url.searchParams.get('state') || '';
      const cookieState = readCookie(request.headers.get('cookie') || '', STATE_COOKIE_NAME);
      const code = url.searchParams.get('code') || '';
      const isRealExchange = Boolean(code) && env?.SHOPIFY_TEST_MODE !== '1';
      const statesMatch = Boolean(cookieState && reqState) && timingSafeEqualStrings(cookieState, reqState);
      if (isRealExchange ? !statesMatch : Boolean(cookieState || reqState) && !statesMatch) {
        return respond({ error: 'OAuth state mismatch' }, 403, { 'set-cookie': CLEAR_STATE_COOKIE });
      }
      if (isRealExchange) {
        try {
          const accessToken = await exchangeOAuthCode(shop, code, clientId, secret);
          const nowSec = Math.floor(Date.now() / 1000);
          const sealed = await sealTokenCookie({ shop, accessToken, iat: nowSec, exp: nowSec + SESSION_TTL_SEC }, secret);
          const host = url.searchParams.get('host') || '';
          const next = `${url.origin}/app?shop=${encodeURIComponent(shop)}${host ? `&host=${encodeURIComponent(host)}` : ''}`;
          const headers = new Headers({ location: next, 'cache-control': 'no-store', ...BASE_SEC_HEADERS });
          headers.append('set-cookie', `${SESSION_COOKIE_NAME}=${encodeURIComponent(sealed)}; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=${SESSION_TTL_SEC}`);
          headers.append('set-cookie', CLEAR_STATE_COOKIE);
          return new Response(null, { status: 302, headers });
        } catch (err) {
          return respond({ error: err.message }, 502, { 'set-cookie': CLEAR_STATE_COOKIE });
        }
      }
      return respond(
        { status: 'oauth_hmac_verified', shop, next: `${url.origin}/app?shop=${encodeURIComponent(shop)}` },
        200,
        { 'set-cookie': CLEAR_STATE_COOKIE },
      );
    }
    if (path === '/webhooks/compliance' || path.startsWith('/webhooks/') || path.startsWith('/app/webhooks/')) {
      if (request.method !== 'POST') return respond({ error: 'Method Not Allowed' }, 405);
      const cl = Number(request.headers.get('content-length') || 0);
      if (Number.isFinite(cl) && cl > MAX_WEBHOOK_BYTES) {
        request.body?.cancel?.().catch?.(() => {});
        return respond({ error: 'Payload Too Large' }, 413);
      }
      const rawBytes = await readBoundedBytes(request, MAX_WEBHOOK_BYTES);
      if (!rawBytes) return respond({ error: 'Payload Too Large' }, 413);
      const hmac = request.headers.get('x-shopify-hmac-sha256') || '';
      if (!(await verifyWebhookHmac(rawBytes, hmac, String(env?.SHOPIFY_API_SECRET || '').trim()))) {
        return respond({ error: 'Invalid webhook HMAC signature' }, 401);
      }
      return respond({ ok: true, topic: request.headers.get('x-shopify-topic') || 'compliance', pii_stored: false }, 200);
    }
    return respond({ error: 'Not found' }, 404);
  },
};
