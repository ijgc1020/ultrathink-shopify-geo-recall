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
};

const tokenExchangeCache = new Map();

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'access-control-allow-origin': '*',
      'cache-control': 'no-store',
      ...BASE_SEC_HEADERS,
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
  return `frame-ancestors ${ancestors};`;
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

async function proxyStaticAsset(request, ctx, cfg) {
  const range = request.headers.get('range');
  const inm = request.headers.get('if-none-match');
  const edgeCache = !range && typeof caches !== 'undefined' && caches?.default ? caches.default : null;
  const cacheKey = edgeCache ? new Request(cfg.cacheUrl, { method: 'GET' }) : null;

  if (edgeCache && cacheKey) {
    try {
      const hit = await edgeCache.match(cacheKey);
      if (hit) {
        const is304 = etagMatches(inm, hit.headers.get('etag'));
        if (is304 || request.method === 'HEAD') {
          hit.body?.cancel?.().catch?.(() => {});
          return new Response(null, { status: is304 ? 304 : 200, headers: hit.headers });
        }
        return hit;
      }
    } catch {}
  }

  const upstream = await fetch(cfg.sourceUrl, { method: request.method, headers: range ? { range } : {} });
  if (!upstream.ok && upstream.status !== 206) {
    upstream.body?.cancel?.().catch?.(() => {});
    return json({ error: cfg.errorMessage }, cfg.fallbackStatus);
  }

  const headers = new Headers({ 'content-type': cfg.contentType, 'cache-control': cfg.cacheControl, 'x-content-type-options': 'nosniff' });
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

async function exchangeTokenCached(shop, jwt, apiKey, secret) {
  const now = Date.now();
  const cacheKey = await sha256Hex(jwt);
  const existing = tokenExchangeCache.get(cacheKey);
  if (existing && existing.expMs > now) return existing.promise;

  if (tokenExchangeCache.size >= MAX_TOKEN_CACHE) {
    for (const [k, v] of tokenExchangeCache) {
      if (v.expMs <= now) tokenExchangeCache.delete(k);
    }
    if (tokenExchangeCache.size >= MAX_TOKEN_CACHE) {
      tokenExchangeCache.delete(tokenExchangeCache.keys().next().value);
    }
  }

  const promise = exchangeShopifySessionToken(shop, jwt, apiKey, secret);
  tokenExchangeCache.set(cacheKey, { expMs: now + TOKEN_EXCHANGE_TTL_MS, promise });
  promise.catch(() => {
    if (tokenExchangeCache.get(cacheKey)?.promise === promise) tokenExchangeCache.delete(cacheKey);
  });
  return promise;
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
      const accessToken = await exchangeTokenCached(verified.shop, jwt, apiKey, secret);
      return { shop: verified.shop, accessToken, authMode: 'app_bridge_token_exchange' };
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

function safeInlineJson(value) {
  return JSON.stringify(value).replace(/</g, '\\u003c');
}

const APP_HTML_MEMO = new Map();
const HTML_ENC = new TextEncoder();

function renderAppHtmlBytes(clientId, defaultShop = 'colourpop.com', managedPricingUrl = buildManagedPricingUrl(defaultShop), appHandle = DEFAULT_APP_HANDLE) {
  const key = `${clientId}|${defaultShop}|${managedPricingUrl}|${appHandle}`;
  let bytes = APP_HTML_MEMO.get(key);
  if (bytes) return bytes;
  const html = renderAppHtml(clientId, defaultShop, managedPricingUrl, appHandle);
  bytes = HTML_ENC.encode(html);
  if (APP_HTML_MEMO.size >= 64) APP_HTML_MEMO.delete(APP_HTML_MEMO.keys().next().value);
  APP_HTML_MEMO.set(key, bytes);
  return bytes;
}

const UI_ICON_PATHS = {
  shield: '<path d="M12 2.75 19.5 5.8v5.6c0 4.8-3.2 8.5-7.5 9.85-4.3-1.35-7.5-5.05-7.5-9.85V5.8L12 2.75Z"/><path d="m9.25 12.1 2 2 3.75-4"/>',
  scan: '<path d="M3.75 7.5V5.75a2 2 0 0 1 2-2H7.5"/><path d="M16.5 3.75h1.75a2 2 0 0 1 2 2V7.5"/><path d="M20.25 16.5v1.75a2 2 0 0 1-2 2H16.5"/><path d="M7.5 20.25H5.75a2 2 0 0 1-2-2V16.5"/><path d="M7.5 12h9"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8"/><path d="M3.6 15h16.8"/><path d="M12 3a13.5 13.5 0 0 1 0 18"/><path d="M12 3a13.5 13.5 0 0 0 0 18"/>',
  spark: '<path d="m12 3 1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9L12 3Z"/>',
  check: '<path d="m5 12.5 4.25 4.25L19 7"/>',
  checkCircle: '<circle cx="12" cy="12" r="9"/><path d="m8.75 12.25 2.25 2.25 4.5-4.75"/>',
  alertTriangle: '<path d="M10.3 3.9 2.7 17.2a1.9 1.9 0 0 0 1.65 2.85h15.3a1.9 1.9 0 0 0 1.65-2.85L13.7 3.9a1.9 1.9 0 0 0-3.4 0Z"/><path d="M12 9.25v4"/><path d="M12 16.5h.01"/>',
  shieldAlert: '<path d="M12 2.75 19.5 5.8v5.6c0 4.8-3.2 8.5-7.5 9.85-4.3-1.35-7.5-5.05-7.5-9.85V5.8L12 2.75Z"/><path d="M12 8.75v3.75"/><path d="M12 15.75h.01"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
  download: '<path d="M12 3.75v11.5"/><path d="m7.75 11.25 4.25 4.25 4.25-4.25"/><path d="M4.5 19.25h15"/>',
  external: '<path d="M14 4.5h5.5V10"/><path d="M10 14 19.5 4.5"/><path d="M18.5 14v4a1.5 1.5 0 0 1-1.5 1.5H6A1.5 1.5 0 0 1 4.5 18V7A1.5 1.5 0 0 1 6 5.5h4"/>',
  fileText: '<path d="M14 3.5H7a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8.5L14 3.5Z"/><path d="M14 3.5v5h5"/><path d="M8.5 13h7"/><path d="M8.5 16.5h4.5"/>',
  lock: '<rect x="5" y="11" width="14" height="9.5" rx="2"/><path d="M8.25 11V7.75a3.75 3.75 0 0 1 7.5 0V11"/>',
  layers: '<path d="m12 3.5 8.5 4.5-8.5 4.5L3.5 8 12 3.5Z"/><path d="m3.5 12.25 8.5 4.5 8.5-4.5"/><path d="m3.5 16.5 8.5 4.5 8.5-4.5"/>',
  gauge: '<path d="M4.75 16.5a8.25 8.25 0 1 1 14.5 0"/><path d="m12 13.5 3.75-3.75"/><circle cx="12" cy="13.5" r="1.25"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5"/><path d="M12 8h.01"/>',
  spinner: '<path d="M12 3a9 9 0 1 1-6.36 2.64"/>',
  radar: '<circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="4"/><path d="M12 12 18 6"/>',
};

function uiIcon(name, cls = 'ico') {
  return `<svg class="${cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${UI_ICON_PATHS[name] || ''}</svg>`;
}

function renderAppHtml(clientId, defaultShop = 'colourpop.com', managedPricingUrl = buildManagedPricingUrl(defaultShop), appHandle = DEFAULT_APP_HANDLE) {
  const safeAppHandle = String(appHandle || DEFAULT_APP_HANDLE).trim().replace(/[^a-z0-9-]/gi, '') || DEFAULT_APP_HANDLE;
  const safeClientId = String(clientId || '').replace(/"/g, '&quot;');
  const safeDefaultShop = String(defaultShop || '').replace(/"/g, '&quot;');
  const pricingUrl = String(managedPricingUrl || buildManagedPricingUrl(defaultShop, safeAppHandle));
  const safePricingHref = pricingUrl.replace(/"/g, '&quot;');
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover" />
  <meta name="shopify-api-key" content="${safeClientId}" />
  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%230c0d0f'/%3E%3Cpath d='M16 5.5 25 9.2v6.6c0 5.4-3.8 9.6-9 10.7-5.2-1.1-9-5.3-9-10.7V9.2L16 5.5z' fill='none' stroke='%2310b981' stroke-width='2.2' stroke-linejoin='round'/%3E%3Cpath d='m12.3 16.2 2.5 2.5 5-5.2' fill='none' stroke='%23f4f4f5' stroke-width='2.2' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E" />
  <script src="https://cdn.shopify.com/shopifycloud/app-bridge.js"></script>
  <title>Ultrathink GEO &amp; Recall Shield — Shopify AI Shopping &amp; EU GPSR App</title>
  <style>
    :root{
      --s1:4px;--s2:8px;--s3:12px;--s4:16px;--s5:24px;--s6:32px;--s7:48px;
      --r-card:14px;--r-inner:10px;--r-ctrl:8px;--r-pill:999px;
      --bg:#0c0d0f;--surf-1:#131519;--surf-1-hover:#1a1d23;--surf-2:#090a0c;
      --line:rgba(255,255,255,.09);--line-strong:rgba(255,255,255,.16);--line-hover:rgba(255,255,255,.26);
      --fg:#f4f4f5;--fg-soft:#d4d4d8;--mut:#9c9fa8;
      --acc:#10b981;--acc-hover:#20c992;--acc-fg:#03150e;--acc-soft:rgba(16,185,129,.11);--acc-line:rgba(16,185,129,.30);
      --ok:#34d399;--ok-soft:rgba(16,185,129,.12);--ok-line:rgba(52,211,153,.30);
      --warn:#f5b942;--warn-soft:rgba(245,158,11,.12);--warn-line:rgba(245,185,66,.32);
      --bad:#fca5a5;--bad-accent:#f87171;--bad-soft:rgba(239,68,68,.12);--bad-line:rgba(248,113,113,.34);
      --shadow-card:0 1px 2px rgba(0,0,0,.45),0 12px 28px -12px rgba(0,0,0,.55);
      --shadow-toast:0 14px 32px -8px rgba(0,0,0,.72),0 0 0 1px rgba(255,255,255,.12);
    }
    @supports (color: oklch(0.71 0.14 162)){
      :root{
        --bg:oklch(0.16 0.004 260);
        --surf-1:oklch(0.195 0.005 260);
        --surf-1-hover:oklch(0.228 0.006 260);
        --surf-2:oklch(0.14 0.003 260);
        --fg:oklch(0.968 0.002 260);
        --fg-soft:oklch(0.868 0.004 260);
        --mut:oklch(0.705 0.006 260);
        --acc:oklch(0.71 0.14 162);
        --acc-hover:oklch(0.755 0.142 162);
        --acc-fg:oklch(0.145 0.028 162);
        --ok:oklch(0.775 0.135 162);
        --warn:oklch(0.81 0.135 82);
        --bad:oklch(0.80 0.11 18);
        --bad-accent:oklch(0.70 0.175 22);
      }
    }
    *,*::before,*::after{box-sizing:border-box}
    html,body{margin:0;padding:0;overflow-x:clip}
    body{
      position:relative;
      min-height:100vh;
      background:var(--bg);
      color:var(--fg);
      font:400 14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,sans-serif;
      -webkit-font-smoothing:antialiased;
      text-rendering:optimizeLegibility;
    }
    body::before{
      content:"";
      position:fixed;
      inset:0 0 auto 0;
      height:280px;
      pointer-events:none;
      z-index:0;
      background-image:
        linear-gradient(90deg,transparent 0%,rgba(16,185,129,.42) 22%,rgba(16,185,129,.42) 78%,transparent 100%),
        linear-gradient(to right,rgba(255,255,255,.03) 1px,transparent 1px),
        linear-gradient(to bottom,rgba(255,255,255,.03) 1px,transparent 1px);
      background-size:100% 1px,32px 32px,32px 32px;
      background-position:0 0,top center,top center;
      background-repeat:no-repeat,repeat,repeat;
      -webkit-mask-image:linear-gradient(to bottom,rgba(0,0,0,.95) 0%,rgba(0,0,0,.45) 45%,transparent 100%);
      mask-image:linear-gradient(to bottom,rgba(0,0,0,.95) 0%,rgba(0,0,0,.45) 45%,transparent 100%);
    }
    .wrap{
      position:relative;
      z-index:1;
      max-width:960px;
      margin:0 auto;
      padding:max(var(--s6),env(safe-area-inset-top)) max(var(--s5),env(safe-area-inset-right)) max(var(--s7),env(safe-area-inset-bottom)) max(var(--s5),env(safe-area-inset-left));
    }
    .ico{width:16px;height:16px;flex:none;display:inline-block}
    .ico-xs{width:14px;height:14px;flex:none;display:inline-block}
    .ico-lg{width:20px;height:20px;flex:none;display:inline-block}
    .num{font-variant-numeric:tabular-nums}
    .hdr{padding-bottom:var(--s5);margin-bottom:var(--s5);border-bottom:1px solid var(--line)}
    .hdr-meta{display:flex;align-items:center;justify-content:space-between;gap:var(--s3);flex-wrap:wrap}
    .brand-lockup{display:flex;align-items:center;gap:var(--s3);min-width:0}
    .brand-mark{
      width:40px;height:40px;flex:none;
      display:grid;place-items:center;
      border-radius:var(--r-inner);
      background:var(--surf-1);
      border:1px solid var(--acc-line);
      color:var(--acc);
      box-shadow:inset 0 1px 0 rgba(255,255,255,.05),0 1px 2px rgba(0,0,0,.45);
    }
    .brand-text{min-width:0}
    .brand{font-size:11px;font-weight:700;letter-spacing:.1em;text-transform:uppercase;color:var(--acc);line-height:1.3}
    .brand-host{font:500 12px/1.35 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:var(--mut);overflow-wrap:anywhere}
    h1{
      margin:var(--s4) 0 var(--s2);
      font-size:clamp(1.4rem,2.4vw,1.85rem);
      line-height:1.2;
      font-weight:700;
      letter-spacing:-0.024em;
      text-wrap:balance;
    }
    h2{margin:0;font-size:16px;line-height:1.3;font-weight:600;letter-spacing:-0.018em;text-wrap:balance}
    h3{margin:0;font-size:15px;line-height:1.3;font-weight:600;letter-spacing:-0.014em;text-wrap:balance}
    p,.sub,.field-hint,.plan-summary,.status-desc,.empty-desc,.alert-desc{text-wrap:pretty}
    .sub{color:var(--mut);margin:0;max-width:68ch;font-size:14.5px;line-height:1.6}
    code{
      font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
      font-size:.9em;
      padding:2px 6px;
      border-radius:6px;
      background:rgba(255,255,255,.06);
      border:1px solid var(--line);
      color:var(--fg);
    }
    .code-chip{font-size:.82em;font-weight:600;color:var(--acc);background:var(--acc-soft);border-color:var(--acc-line);vertical-align:0.04em}
    .card{
      background:var(--surf-1);
      border:1px solid var(--line);
      border-radius:var(--r-card);
      padding:var(--s5);
      margin-bottom:var(--s4);
      box-shadow:inset 0 1px 0 rgba(255,255,255,.05),var(--shadow-card);
    }
    .sec-head,.billing-head{display:flex;align-items:flex-start;justify-content:space-between;gap:var(--s3);flex-wrap:wrap;margin-bottom:var(--s4)}
    .sec-title{display:flex;align-items:center;gap:var(--s2);color:var(--fg)}
    .sec-title .ico{color:var(--acc)}
    .feed-tag{display:inline-flex;align-items:center;gap:6px;font-size:12px;color:var(--mut);padding:4px 10px;border-radius:var(--r-pill);background:var(--surf-2);border:1px solid var(--line)}
    .feed-tag .ico-xs{color:var(--acc)}
    .scan-form{display:flex;flex-direction:column;gap:var(--s2)}
    .field-label{display:inline-block;font-size:12.5px;font-weight:600;color:var(--fg-soft);letter-spacing:-0.006em}
    .scan-controls{display:flex;flex-wrap:wrap;gap:var(--s2);align-items:stretch}
    .input-wrap{position:relative;flex:1 1 260px;min-width:0;display:flex;align-items:center}
    .input-ico{position:absolute;left:12px;color:var(--mut);pointer-events:none}
    input{
      width:100%;min-width:0;min-height:44px;
      padding:10px 12px 10px 38px;
      background:var(--surf-2);
      color:var(--fg);
      border:1px solid var(--line-strong);
      border-radius:var(--r-ctrl);
      font:500 13.5px/1.35 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
      transition:border-color .15s ease,box-shadow .15s ease;
    }
    input::placeholder{color:var(--mut);opacity:.72}
    input:hover{border-color:var(--line-hover)}
    .field-hint{margin:0;font-size:12.5px;color:var(--mut);line-height:1.5}
    button,a.btn{
      display:inline-flex;align-items:center;justify-content:center;gap:var(--s2);
      min-height:44px;padding:0 var(--s4);
      border-radius:var(--r-ctrl);
      font:600 13.5px/1.2 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,sans-serif;
      letter-spacing:-0.008em;
      cursor:pointer;text-decoration:none;white-space:nowrap;
      transition:background-color .15s ease,border-color .15s ease,color .15s ease,transform .12s ease,box-shadow .15s ease;
    }
    .btn-primary{
      background:var(--acc);color:var(--acc-fg);
      border:1px solid rgba(255,255,255,.12);
      box-shadow:inset 0 1px 0 rgba(255,255,255,.22),0 1px 2px rgba(0,0,0,.45);
    }
    .btn-primary:hover:not(:disabled){
      background:var(--acc-hover);
      box-shadow:inset 0 1px 0 rgba(255,255,255,.28),0 2px 6px rgba(0,0,0,.5);
    }
    .btn-sec{
      background:rgba(255,255,255,.04);color:var(--fg);
      border:1px solid var(--line-strong);
      box-shadow:inset 0 1px 0 rgba(255,255,255,.05);
    }
    .btn-sec:hover:not(:disabled){background:var(--surf-1-hover);border-color:var(--line-hover)}
    .btn-sm{min-height:36px;padding:0 var(--s3);font-size:12.5px}
    .btn-full{width:100%}
    button:disabled{opacity:.72;cursor:wait}
    button:not(:disabled):active,a.btn:active{transform:scale(.985)}
    :is(input,button,a.btn,.foot a,.alert-link,.notice-link):focus-visible{outline:2px solid var(--acc);outline-offset:2px}
    .inline-notice{
      display:flex;align-items:center;gap:var(--s2);
      margin-top:var(--s3);padding:10px var(--s3);
      border-radius:var(--r-inner);
      background:var(--acc-soft);border:1px solid var(--acc-line);
      font-size:12.5px;color:var(--fg-soft);
    }
    .inline-notice:empty{display:none}
    .inline-notice .ico-xs{color:var(--acc)}
    .notice-link{color:var(--acc);font-weight:600;text-decoration:underline;text-underline-offset:2px}
    .results{margin-top:var(--s4);min-width:0}
    .empty-state{
      display:flex;align-items:flex-start;gap:var(--s4);
      padding:var(--s5);
      background:var(--surf-2);
      border:1px dashed var(--line-strong);
      border-radius:var(--r-inner);
    }
    .empty-ico{
      width:40px;height:40px;flex:none;
      display:grid;place-items:center;
      border-radius:var(--r-inner);
      background:var(--acc-soft);border:1px solid var(--acc-line);
      color:var(--acc);
    }
    .empty-title{margin:0 0 var(--s1);font-size:14.5px;font-weight:600;color:var(--fg)}
    .empty-desc{margin:0;font-size:13px;color:var(--mut);line-height:1.55}
    .kpi{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:var(--s3);margin:0 0 var(--s4)}
    .k{
      background:var(--surf-2);
      border:1px solid var(--line);
      border-radius:var(--r-inner);
      padding:var(--s4);
      display:flex;flex-direction:column;gap:var(--s2);
      min-width:0;
      box-shadow:inset 0 1px 0 rgba(255,255,255,.04);
    }
    .k-head{display:flex;align-items:center;gap:6px;font-size:12px;font-weight:500;color:var(--mut)}
    .k-val{
      font-size:24px;line-height:1.1;font-weight:700;letter-spacing:-0.025em;
      font-variant-numeric:tabular-nums;color:var(--fg);
    }
    .k-val small{font-size:13px;font-weight:500;color:var(--mut);margin-left:2px}
    .k-val.acc{color:var(--acc)} .k-val.ok{color:var(--ok)} .k-val.warn{color:var(--warn)} .k-val.bad{color:var(--bad)}
    .k-sub{display:inline-flex;align-items:center;gap:5px;font-size:12px;color:var(--mut);font-variant-numeric:tabular-nums;min-width:0}
    .k-sub.ok{color:var(--ok)} .k-sub.warn{color:var(--warn)} .k-sub.bad{color:var(--bad)}
    .meter{height:4px;border-radius:var(--r-pill);background:rgba(255,255,255,.09);overflow:hidden;margin-top:2px}
    .meter-fill{display:block;height:100%;border-radius:var(--r-pill)}
    .meter-fill.ok{background:var(--ok)} .meter-fill.acc{background:var(--acc)} .meter-fill.warn{background:var(--warn)}
    .status-card{
      display:flex;align-items:flex-start;gap:var(--s3);
      padding:var(--s4);
      border-radius:var(--r-inner);
      border:1px solid var(--line);
      margin-bottom:var(--s4);
      font-variant-numeric:tabular-nums;
    }
    .status-card.ok{background:var(--ok-soft);border-color:var(--ok-line)}
    .status-card.ok .status-ico{color:var(--ok)}
    .status-card.bad{background:var(--bad-soft);border-color:var(--bad-line)}
    .status-card.bad .status-ico{color:var(--bad-accent)}
    .status-ico{margin-top:1px;flex:none;display:inline-flex}
    .status-card strong{display:block;font-size:14px;font-weight:600;color:var(--fg);margin-bottom:2px}
    .status-desc{margin:0;font-size:13px;color:var(--fg-soft);line-height:1.5}
    .recall-panel{
      background:rgba(26,14,16,.9);
      border:1px solid var(--bad-line);
      border-radius:var(--r-inner);
      padding:var(--s4);
      margin-bottom:var(--s4);
    }
    .recall-head{display:flex;align-items:center;gap:var(--s2);flex-wrap:wrap;margin-bottom:var(--s3);color:var(--bad)}
    .recall-head strong{font-size:14px;color:var(--fg)}
    .recall-sub{margin-left:auto;font-size:12px;color:var(--mut)}
    .recall-list{display:flex;flex-direction:column;gap:var(--s2)}
    .alert{
      display:flex;align-items:flex-start;gap:var(--s3);
      background:var(--surf-2);
      border:1px solid var(--bad-line);
      border-radius:var(--r-inner);
      padding:var(--s3) var(--s4);
      font-size:13px;
    }
    .alert-ico{color:var(--bad-accent);margin-top:2px;flex:none;display:inline-flex}
    .alert-body{min-width:0;flex:1}
    .alert-top{display:flex;align-items:center;gap:var(--s2);flex-wrap:wrap;margin-bottom:4px}
    .alert-top strong{font-size:13.5px;color:var(--fg);overflow-wrap:anywhere}
    .alert-desc{margin:0 0 6px;font-size:12.5px;color:var(--fg-soft)}
    .alert-meta{display:flex;align-items:center;gap:var(--s3);flex-wrap:wrap;font-size:12px;color:var(--mut);font-variant-numeric:tabular-nums}
    .alert-link{display:inline-flex;align-items:center;gap:4px;color:var(--acc);font-weight:600;text-decoration:none}
    .alert-link:hover{text-decoration:underline;text-underline-offset:2px}
    .code-panel{
      background:var(--surf-2);
      border:1px solid var(--line);
      border-radius:var(--r-inner);
      overflow:hidden;
      min-width:0;
    }
    .code-head{
      display:flex;align-items:center;justify-content:space-between;gap:var(--s3);flex-wrap:wrap;
      padding:var(--s3) var(--s4);
      background:rgba(255,255,255,.025);
      border-bottom:1px solid var(--line);
    }
    .code-title{display:flex;align-items:center;gap:var(--s2);flex-wrap:wrap;min-width:0}
    .code-title .ico{color:var(--acc)}
    .code-actions{display:flex;align-items:center;gap:var(--s2);flex-wrap:wrap}
    .code-well{
      margin:0;padding:var(--s4);
      background:var(--surf-2);
      overflow:auto;max-height:320px;max-width:100%;
      font:12.5px/1.55 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
      color:var(--fg-soft);
      tab-size:2;
    }
    .pill{
      display:inline-flex;align-items:center;gap:5px;
      max-width:100%;
      padding:3px 10px;border-radius:var(--r-pill);
      font-size:11.5px;font-weight:600;line-height:1.3;
      background:rgba(255,255,255,.05);color:var(--fg-soft);
      border:1px solid var(--line);
      font-variant-numeric:tabular-nums;
      overflow-wrap:anywhere;
    }
    .pill.live{background:var(--ok-soft);color:var(--ok);border-color:var(--ok-line)}
    .pill.accent{background:var(--acc-soft);color:var(--acc);border-color:var(--acc-line)}
    .pill.danger{background:var(--bad-soft);color:var(--bad);border-color:var(--bad-line)}
    .plan-summary{margin:6px 0 0;font-size:13px;color:var(--mut);display:flex;align-items:center;gap:var(--s2);flex-wrap:wrap;font-variant-numeric:tabular-nums}
    .plan-note{color:var(--mut)}
    .plans{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:var(--s4)}
    .plan{
      background:var(--surf-2);
      border:1px solid var(--line);
      border-radius:var(--r-inner);
      padding:var(--s5);
      display:flex;flex-direction:column;justify-content:space-between;gap:var(--s4);
      min-width:0;
      box-shadow:inset 0 1px 0 rgba(255,255,255,.04);
      transition:border-color .15s ease,box-shadow .15s ease;
    }
    .plan.active{
      border-color:var(--acc-line);
      box-shadow:inset 0 1px 0 rgba(16,185,129,.22),0 0 0 1px rgba(16,185,129,.16);
    }
    .plan-top{display:flex;align-items:center;justify-content:space-between;gap:var(--s2);margin-bottom:var(--s2)}
    .price{display:flex;align-items:baseline;gap:6px;margin:var(--s2) 0 var(--s3);font-variant-numeric:tabular-nums}
    .price-amt{font-size:28px;line-height:1.1;font-weight:700;letter-spacing:-0.03em;color:var(--fg);font-variant-numeric:tabular-nums}
    .price-unit{font-size:13px;color:var(--mut);font-weight:500}
    .feat-list{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:var(--s2)}
    .feat-list li{display:flex;align-items:flex-start;gap:var(--s2);font-size:13px;color:var(--fg-soft);line-height:1.45}
    .feat-list .ico-xs{margin-top:3px;color:var(--ok)}
    .plan-pro .feat-list .ico-xs{color:var(--acc)}
    .foot{
      margin-top:var(--s5);padding-top:var(--s4);
      border-top:1px solid var(--line);
      font-size:12.5px;color:var(--mut);
      display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:var(--s3);
    }
    .foot-note{display:inline-flex;align-items:center;gap:6px}
    .foot-links{display:flex;align-items:center;gap:var(--s4);flex-wrap:wrap}
    .foot a{color:var(--fg-soft);text-decoration:none;border-radius:4px}
    .foot a:hover{color:var(--acc)}
    @keyframes shimmer{0%{background-position:200% 0}100%{background-position:-200% 0}}
    @keyframes spin{to{transform:rotate(360deg)}}
    .skel{
      border-radius:6px;
      background:linear-gradient(90deg,rgba(255,255,255,.04) 25%,rgba(255,255,255,.10) 50%,rgba(255,255,255,.04) 75%);
      background-size:200% 100%;
      animation:shimmer 1.4s ease-in-out infinite;
    }
    .skel-card{gap:var(--s3)}
    .skel-sm{height:12px;width:62%}
    .skel-lg{height:26px;width:48%}
    .skel-bar{height:6px;width:82%}
    .skel-banner{height:56px;width:100%;border-radius:var(--r-inner);margin-bottom:var(--s4)}
    .skel-code{height:148px;width:100%;border-radius:var(--r-inner)}
    .spin{animation:spin .85s linear infinite}
    .toast{
      position:fixed;
      right:max(var(--s5),env(safe-area-inset-right));
      bottom:max(var(--s5),env(safe-area-inset-bottom));
      z-index:50;
      display:flex;align-items:center;gap:var(--s2);
      max-width:min(380px,calc(100vw - 32px));
      padding:12px var(--s4);
      border-radius:var(--r-inner);
      background:var(--surf-1-hover);color:var(--fg);
      border:1px solid var(--line-strong);
      box-shadow:var(--shadow-toast);
      font-size:13px;font-weight:500;
      opacity:0;transform:translateY(10px);pointer-events:none;
      transition:opacity .18s ease,transform .18s ease;
    }
    .toast.show{opacity:1;transform:translateY(0);pointer-events:auto}
    .toast.ok{border-color:var(--ok-line)} .toast.ok .ico{color:var(--ok)}
    .toast.error{border-color:var(--bad-line);background:#1c1012} .toast.error .ico{color:var(--bad-accent)}
    .toast.info{border-color:var(--acc-line)} .toast.info .ico{color:var(--acc)}
    @media (max-width: 720px){
      .plans{grid-template-columns:1fr}
    }
    @media (max-width: 560px){
      .wrap{padding:max(var(--s5),env(safe-area-inset-top)) max(var(--s4),env(safe-area-inset-right)) max(var(--s6),env(safe-area-inset-bottom)) max(var(--s4),env(safe-area-inset-left))}
      .card{padding:var(--s4)}
      .hdr-meta,.sec-head,.billing-head,.code-head{flex-direction:column;align-items:flex-start}
      .scan-controls{flex-direction:column;align-items:stretch}
      .input-wrap{flex:none;width:100%}
      .scan-controls button,.scan-controls a.btn,.billing-head a.btn{width:100%;white-space:normal;text-align:center;padding:10px var(--s3)}
      .kpi{grid-template-columns:repeat(2,minmax(0,1fr));gap:var(--s2)}
      .k{padding:var(--s3)}
      .k-val{font-size:21px}
      .code-actions{width:100%;display:grid;grid-template-columns:repeat(2,minmax(0,1fr))}
      .btn-sm{min-height:44px;width:100%;padding:0 var(--s2)}
      .empty-state{flex-direction:column;padding:var(--s4);gap:var(--s3)}
      .plan{padding:var(--s4)}
      .foot{flex-direction:column;align-items:flex-start;gap:var(--s2)}
      .toast{left:max(var(--s4),env(safe-area-inset-left));right:max(var(--s4),env(safe-area-inset-right));bottom:max(var(--s4),env(safe-area-inset-bottom));max-width:none}
    }
    @media (prefers-reduced-motion: reduce){
      *,*::before,*::after{animation-duration:.01ms!important;animation-iteration-count:1!important;transition-duration:.01ms!important;scroll-behavior:auto!important}
      .skel{animation:none;background:rgba(255,255,255,.07)}
      .spin{animation:none}
      button:not(:disabled):active,a.btn:active{transform:none}
    }
  </style>
</head>
<body>
<div class="wrap">
  <header class="hdr">
    <div class="hdr-meta">
      <div class="brand-lockup">
        <div class="brand-mark">${uiIcon('shield', 'ico-lg')}</div>
        <div class="brand-text">
          <div class="brand">Ultrathink Labs · Shopify Partner App</div>
          <div class="brand-host">app.eurocompliancestudio.com</div>
        </div>
      </div>
      <div id="authStatus" class="pill">${uiIcon('radar', 'ico-xs')}<span>Embedded session · Standby</span></div>
    </div>
    <h1>GEO <code class="code-chip">/llms.txt</code> &amp; EU GPSR / US CPSC Recall Shield</h1>
    <p class="sub">Improve ChatGPT &amp; Perplexity shopping visibility and screen your catalog barcodes against live FR RappelConso GTIN &amp; US CPSC safety recalls.</p>
  </header>

  <main>
    <section class="card" aria-labelledby="scanHeading">
      <div class="sec-head">
        <div class="sec-title">${uiIcon('scan')}<h2 id="scanHeading">Catalog Audit &amp; <code>/llms.txt</code> Builder</h2></div>
        <span class="feed-tag">${uiIcon('shield', 'ico-xs')}<span>Live FR RappelConso · US CPSC</span></span>
      </div>
      <form id="scanForm" class="scan-form" onsubmit="handleScanSubmit(event)" novalidate>
        <label for="shop" class="field-label">Shopify store domain</label>
        <div class="scan-controls">
          <div class="input-wrap">
            ${uiIcon('globe', 'ico input-ico')}
            <input id="shop" name="shop" type="text" inputmode="url" autocomplete="off" spellcheck="false" value="${safeDefaultShop}" placeholder="your-store.myshopify.com" aria-describedby="shopHint" />
          </div>
          <button type="submit" id="scanBtn" class="btn-primary">${uiIcon('scan')}<span>Scan catalog &amp; build /llms.txt</span></button>
          <a id="upgradeTopBtn" class="btn btn-sec" href="${safePricingHref}" target="_top" onclick="openManagedPricing(event)">${uiIcon('spark')}<span>Upgrade to Pro · $14/mo</span></a>
        </div>
        <p id="shopHint" class="field-hint">Enter a <code>.myshopify.com</code> handle or public Shopify storefront domain. Authenticated Admin sessions automatically scan private GTIN/EAN barcodes.</p>
      </form>
      <div id="billingMsg" class="inline-notice" role="status" aria-live="polite"></div>
      <div id="out" class="results" aria-live="polite">
        <div class="empty-state">
          <div class="empty-ico">${uiIcon('shield', 'ico-lg')}</div>
          <div>
            <p class="empty-title">Ready to audit your catalog</p>
            <p class="empty-desc">Run a scan to calculate your AI-shopping GEO score, build a ready-to-deploy <code>/llms.txt</code> index, and screen SKUs against live EU &amp; US safety recalls.</p>
          </div>
        </div>
      </div>
    </section>

    <section class="card" id="billingCard" aria-labelledby="billingHeading">
      <div class="billing-head">
        <div>
          <div class="sec-title">${uiIcon('spark')}<h2 id="billingHeading">Pricing &amp; plan management</h2></div>
          <p id="planSummary" class="plan-summary"><span>Current plan:</span> <span class="pill live" id="planPill">${uiIcon('checkCircle', 'ico-xs')}<span>Free Starter ($0/mo)</span></span> <span class="plan-note">Managed directly through Shopify Billing.</span></p>
        </div>
        <a id="managePlansLink" class="btn btn-sec" href="${safePricingHref}" target="_top" onclick="openManagedPricing(event)">${uiIcon('external')}<span>Manage plan in Shopify</span></a>
      </div>
      <div class="plans">
        <div class="plan active" id="cardFree">
          <div>
            <div class="plan-top"><h3>Free Starter</h3><span class="pill live" id="freeBadge">${uiIcon('checkCircle', 'ico-xs')}<span>Active</span></span></div>
            <div class="price"><span class="price-amt">$0</span><span class="price-unit">/ month</span></div>
            <ul class="feat-list">
              <li>${uiIcon('check', 'ico-xs')}<span>Up to <strong class="num">25</strong> catalog SKUs per scan</span></li>
              <li>${uiIcon('check', 'ico-xs')}<span>AI-shopping GEO score &amp; <code>/llms.txt</code> generator</span></li>
              <li>${uiIcon('check', 'ico-xs')}<span>Live FR RappelConso &amp; US CPSC recall screening</span></li>
            </ul>
          </div>
          <a id="btnChooseFree" class="btn btn-sec btn-full" href="${safePricingHref}" target="_top" onclick="openManagedPricing(event)">${uiIcon('external')}<span>Switch / Downgrade to Free</span></a>
        </div>
        <div class="plan plan-pro" id="cardPro">
          <div>
            <div class="plan-top"><h3>Pro Plan</h3><span class="pill accent" id="proBadge">${uiIcon('spark', 'ico-xs')}<span>7-day free trial</span></span></div>
            <div class="price"><span class="price-amt">$14</span><span class="price-unit">/ month</span></div>
            <ul class="feat-list">
              <li>${uiIcon('check', 'ico-xs')}<span>Unlimited catalog SKUs &amp; Admin GraphQL sync</span></li>
              <li>${uiIcon('check', 'ico-xs')}<span>Full GTIN/EAN barcode recall shield coverage</span></li>
              <li>${uiIcon('check', 'ico-xs')}<span>Automated AI-shopping &amp; EU GPSR compliance checks</span></li>
            </ul>
          </div>
          <a id="btnChoosePro" class="btn btn-primary btn-full" href="${safePricingHref}" target="_top" onclick="openManagedPricing(event)">${uiIcon('spark')}<span>Upgrade to Pro · $14/mo</span></a>
        </div>
      </div>
    </section>
  </main>

  <footer class="foot">
    <span class="foot-note">${uiIcon('lock', 'ico-xs')}<span>Zero customer PII stored · Stateless GDPR compliant</span></span>
    <nav class="foot-links" aria-label="Legal and resources">
      <a href="https://eurocompliancestudio.com/privacy" target="_blank" rel="noopener noreferrer">Privacy Policy</a>
      <a href="https://eurocompliancestudio.com/terms" target="_blank" rel="noopener noreferrer">Terms</a>
      <a href="https://eurocompliancestudio.com/studio" target="_blank" rel="noopener noreferrer">EuroCompliance Studio</a>
    </nav>
  </footer>
</div>
<div id="toast" class="toast" role="status" aria-live="polite" aria-atomic="true"></div>
<script>
const $ = (id) => document.getElementById(id);
const APP_HANDLE = ${safeInlineJson(safeAppHandle)};
const ICONS = ${safeInlineJson(UI_ICON_PATHS)};
let lastLlms = '';
let authenticatedShop = '';
let managedPricingUrl = ${safeInlineJson(pricingUrl)};
let isScanning = false;
let toastTimer = 0;
function esc(v){return String(v??'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');}
function ico(name, cls){return '<svg class="' + (cls || 'ico') + '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + (ICONS[name] || '') + '</svg>';}
function showToast(message, tone){
  const el = $('toast');
  if(!el) return;
  const kind = tone === 'ok' || tone === 'error' ? tone : 'info';
  const iconName = kind === 'ok' ? 'checkCircle' : (kind === 'error' ? 'alertTriangle' : 'info');
  el.className = 'toast ' + kind;
  el.innerHTML = ico(iconName) + '<span>' + esc(message) + '</span>';
  el.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('show'), 3200);
}
function derivePricingUrl(shop){
  const s = String(shop||'').trim().toLowerCase();
  if(/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.myshopify\\.com$/.test(s)){
    return 'https://admin.shopify.com/store/' + s.slice(0, -14) + '/charges/' + APP_HANDLE + '/pricing_plans';
  }
  return managedPricingUrl || ('https://admin.shopify.com/charges/' + APP_HANDLE + '/pricing_plans');
}
function syncPricingLinks(url){
  if(typeof url !== 'string' || !/^https:\\/\\/admin\\.shopify\\.com\\//.test(url)) return;
  managedPricingUrl = url;
  for(const id of ['upgradeTopBtn','managePlansLink','btnChooseFree','btnChoosePro']){
    const el = $(id);
    if(el) el.setAttribute('href', url);
  }
}
function applySessionShop(shop){
  if(!shop) return;
  authenticatedShop = shop;
  const inp = $('shop');
  if(inp && !inp.value.endsWith('.myshopify.com')) inp.value = shop;
  syncPricingLinks(derivePricingUrl(shop));
}
function openManagedPricing(ev){
  if(ev && typeof ev.preventDefault === 'function') ev.preventDefault();
  const target = derivePricingUrl(authenticatedShop || ($('shop')||{}).value || '');
  syncPricingLinks(target);
  const msg = $('billingMsg');
  if(msg) msg.innerHTML = ico('external', 'ico-xs') + '<span>Opening Shopify Managed Pricing plan picker… <a class="notice-link" href="' + esc(target) + '" target="_top">Continue to Shopify Plans &rarr;</a></span>';
  showToast('Opening Shopify Managed Pricing…', 'info');
  try{ if(window.open(target, '_top')) return; }catch{}
  try{ (window.top || window).location.href = target; }catch{ window.open(target, '_blank', 'noopener'); }
}
async function authHeaders(){
  try{
    if(window.shopify && typeof window.shopify.idToken === 'function'){
      const tok = await window.shopify.idToken();
      if(tok) return { Authorization: 'Bearer ' + tok };
    }
  }catch{}
  return {};
}
async function refreshBillingStatus(){
  const headers = await authHeaders();
  const url = '/api/billing/status?shop=' + encodeURIComponent(authenticatedShop || ($('shop')||{}).value || '');
  try{
    let r = await fetch(url);
    let d = r.ok ? await r.json() : null;
    if((!r.ok || !d?.authenticated) && headers.Authorization){
      r = await fetch(url, { headers });
      d = r.ok ? await r.json() : null;
    }
    if(!r.ok || !d) return;
    if(d.authenticated && d.shop) applySessionShop(d.shop);
    if(d.managed_pricing_url) syncPricingLinks(d.managed_pricing_url);
    const pro = Boolean(d.is_pro);
    const planLabel = d.current_plan || (pro ? 'Pro Plan ($14.00/mo · Active)' : 'Free Starter ($0/mo)');
    if($('planPill')) $('planPill').innerHTML = ico(pro ? 'spark' : 'checkCircle', 'ico-xs') + '<span>' + esc(planLabel) + '</span>';
    if($('cardFree')) $('cardFree').classList.toggle('active', !pro);
    if($('cardPro')) $('cardPro').classList.toggle('active', pro);
    if($('freeBadge')){
      $('freeBadge').innerHTML = ico(pro ? 'info' : 'checkCircle', 'ico-xs') + '<span>' + (pro ? 'Downgrade option' : 'Active') + '</span>';
      $('freeBadge').className = pro ? 'pill' : 'pill live';
    }
    if($('proBadge')){
      $('proBadge').innerHTML = ico(pro ? 'checkCircle' : 'spark', 'ico-xs') + '<span>' + (pro ? 'Active plan' : '7-day free trial') + '</span>';
      $('proBadge').className = pro ? 'pill live' : 'pill accent';
    }
    if($('upgradeTopBtn')) $('upgradeTopBtn').innerHTML = ico(pro ? 'external' : 'spark') + '<span>' + (pro ? 'Manage Pro plan' : 'Upgrade to Pro · $14/mo') + '</span>';
    if($('btnChoosePro')) $('btnChoosePro').innerHTML = ico(pro ? 'external' : 'spark') + '<span>' + (pro ? 'Manage active Pro plan' : 'Upgrade to Pro · $14/mo') + '</span>';
    if($('btnChooseFree')) $('btnChooseFree').innerHTML = ico('external') + '<span>' + (pro ? 'Downgrade to Free · $0/mo' : 'Switch / Downgrade to Free') + '</span>';
  }catch{}
}
function setScanBusy(busy){
  isScanning = busy;
  const btn = $('scanBtn');
  if(!btn) return;
  btn.disabled = busy;
  btn.setAttribute('aria-busy', busy ? 'true' : 'false');
  btn.innerHTML = busy
    ? ico('spinner', 'ico spin') + '<span>Scanning catalog…</span>'
    : ico('scan') + '<span>Scan catalog &amp; build /llms.txt</span>';
}
function renderScanSkeleton(){
  const box = '<div class="k skel-card"><div class="skel skel-sm"></div><div class="skel skel-lg"></div><div class="skel skel-bar"></div></div>';
  return '<div class="skel-wrap" aria-label="Scanning catalog"><div class="kpi">' + box + box + box + box + '</div><div class="skel skel-banner"></div><div class="skel skel-code"></div></div>';
}
function formatCatalogSource(src){
  const labels = {
    shopify_admin_graphql: 'Admin GraphQL',
    products_json: 'Storefront JSON',
    sitemap_products_xml: 'Product Sitemap',
    none: 'No public catalog',
  };
  return labels[src] || String(src || 'Storefront');
}
function safeHttpUrl(raw){
  const s = String(raw || '').trim();
  return /^https?:\\/\\//i.test(s) ? s : '';
}
function handleScanSubmit(ev){
  if(ev && typeof ev.preventDefault === 'function') ev.preventDefault();
  runScan();
}
async function runScan(){
  if(isScanning) return;
  const shop = (($('shop')||{}).value || '').trim();
  const out = $('out');
  if(!shop){
    if(out) out.innerHTML = '<div class="status-card bad"><span class="status-ico">' + ico('alertTriangle') + '</span><div><strong>Enter a Shopify store domain</strong><p class="status-desc">Provide a <code>.myshopify.com</code> handle or public storefront URL before scanning.</p></div></div>';
    showToast('Enter a store domain to scan', 'error');
    return;
  }
  setScanBusy(true);
  if(out){
    out.setAttribute('aria-busy', 'true');
    out.innerHTML = renderScanSkeleton();
  }
  try{
    const headers = await authHeaders();
    const r = await fetch('/api/scan?shop=' + encodeURIComponent(shop), { headers });
    let d = null;
    try{ d = await r.json(); }catch{}
    if(!r.ok || !d){
      const errMsg = (d && d.error) || ('Scan failed (' + r.status + ')');
      if(out) out.innerHTML = '<div class="status-card bad"><span class="status-ico">' + ico('alertTriangle') + '</span><div><strong>Catalog scan failed</strong><p class="status-desc">' + esc(errMsg) + '</p></div></div>';
      showToast(errMsg, 'error');
      return;
    }
    lastLlms = d.generated_llms_txt || '';
    const score = Math.max(0, Math.min(100, Number(d.ai_shopping_geo_score) || 0));
    const skus = Number(d.products_scanned) || 0;
    const checked = Number(d.global_recalls_checked) || 0;
    const alerts = Array.isArray(d.recall_alerts) ? d.recall_alerts : [];
    const alertCount = Number(d.recall_alerts_count) || alerts.length;
    const hasLlms = Boolean(d.has_llms_txt);
    const scoreTone = score >= 75 ? 'ok' : (score >= 50 ? 'acc' : 'warn');
    const srcLabel = formatCatalogSource(d.catalog_source);
    const recallsHtml = alerts.length
      ? '<div class="recall-panel">'
        + '<div class="recall-head">' + ico('shieldAlert') + '<strong><span class="num">' + alerts.length + '</span> Active Safety Recall Match' + (alerts.length === 1 ? '' : 'es') + '</strong><span class="recall-sub num">' + checked + ' EU/US notices checked</span></div>'
        + '<div class="recall-list">' + alerts.map((a) => {
          const noticeUrl = safeHttpUrl(a.official_url);
          return '<div class="alert">'
            + '<span class="alert-ico">' + ico('alertTriangle') + '</span>'
            + '<div class="alert-body">'
            + '<div class="alert-top"><strong>' + esc(a.product_title || 'Flagged SKU') + '</strong><span class="pill danger">' + esc(a.match_reason || 'Recall match') + '</span></div>'
            + (a.recall_product ? '<p class="alert-desc">' + esc(a.recall_product) + '</p>' : '')
            + '<div class="alert-meta"><span>' + esc(a.recall_source || 'Recall Feed') + ' · Ref ' + esc(a.recall_reference || 'N/A') + '</span>'
            + (noticeUrl ? '<a class="alert-link" href="' + esc(noticeUrl) + '" target="_blank" rel="noopener noreferrer">Official notice ' + ico('external', 'ico-xs') + '</a>' : '')
            + '</div></div></div>';
        }).join('') + '</div></div>'
      : '<div class="status-card ok"><span class="status-ico">' + ico('shield') + '</span><div><strong>Zero active safety recall matches</strong><p class="status-desc">Screened against <span class="num">' + checked + '</span> live FR RappelConso GTIN &amp; US CPSC recall records.</p></div></div>';
    if(out){
      out.innerHTML = ''
        + '<div class="kpi">'
        + '<div class="k"><div class="k-head">' + ico('gauge', 'ico-xs') + '<span>AI Shopping GEO</span></div><div class="k-val ' + scoreTone + '">' + score + '<small>/100</small></div><div class="meter" aria-hidden="true"><span class="meter-fill ' + scoreTone + '" style="width:' + score + '%"></span></div></div>'
        + '<div class="k"><div class="k-head">' + ico('layers', 'ico-xs') + '<span>SKUs Scanned</span></div><div class="k-val acc">' + skus + '</div><div class="k-sub">' + esc(srcLabel) + '</div></div>'
        + '<div class="k"><div class="k-head">' + ico('fileText', 'ico-xs') + '<span>/llms.txt</span></div><div class="k-val ' + (hasLlms ? 'ok' : 'warn') + '">' + (hasLlms ? 'Live' : 'Missing') + '</div><div class="k-sub ' + (hasLlms ? 'ok' : 'warn') + '">' + ico(hasLlms ? 'checkCircle' : 'alertTriangle', 'ico-xs') + '<span>' + (hasLlms ? 'Indexed' : 'Ready to deploy') + '</span></div></div>'
        + '<div class="k"><div class="k-head">' + ico(alertCount ? 'shieldAlert' : 'shield', 'ico-xs') + '<span>Recall Alerts</span></div><div class="k-val ' + (alertCount ? 'bad' : 'ok') + '">' + alertCount + '</div><div class="k-sub ' + (alertCount ? 'bad' : 'ok') + '">' + ico(alertCount ? 'alertTriangle' : 'checkCircle', 'ico-xs') + '<span>' + (alertCount ? 'Review required' : 'Catalog clear') + '</span></div></div>'
        + '</div>'
        + recallsHtml
        + '<div class="code-panel">'
        + '<div class="code-head"><div class="code-title">' + ico('fileText') + '<h3>Ready-to-deploy <code>/llms.txt</code></h3><span class="pill code-meta">' + esc(srcLabel) + '</span></div>'
        + '<div class="code-actions"><button type="button" class="btn-sec btn-sm" onclick="copyLlms(this)">' + ico('copy', 'ico-xs') + '<span>Copy /llms.txt</span></button><button type="button" class="btn-sec btn-sm" onclick="downloadLlms()">' + ico('download', 'ico-xs') + '<span>Download /llms.txt</span></button></div></div>'
        + '<pre class="code-well">' + esc(lastLlms) + '</pre>'
        + '</div>';
    }
    showToast(alertCount ? ('Scan complete · ' + alertCount + ' recall alert' + (alertCount === 1 ? '' : 's') + ' found') : ('Scan complete · ' + skus + ' SKUs audited'), alertCount ? 'error' : 'ok');
  }catch(err){
    const msg = (err && err.message) || 'Network error while scanning catalog';
    if(out) out.innerHTML = '<div class="status-card bad"><span class="status-ico">' + ico('alertTriangle') + '</span><div><strong>Catalog scan failed</strong><p class="status-desc">' + esc(msg) + '</p></div></div>';
    showToast(msg, 'error');
  }finally{
    setScanBusy(false);
    if(out) out.removeAttribute('aria-busy');
  }
}
async function copyLlms(btn){
  if(!lastLlms) return;
  let copied = false;
  try{
    if(navigator.clipboard && typeof navigator.clipboard.writeText === 'function'){
      await navigator.clipboard.writeText(lastLlms);
      copied = true;
    }
  }catch{}
  if(!copied){
    try{
      const ta = document.createElement('textarea');
      ta.value = lastLlms;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      copied = document.execCommand('copy');
      document.body.removeChild(ta);
    }catch{}
  }
  if(copied){
    showToast('Copied /llms.txt to clipboard', 'ok');
    if(btn){
      btn.innerHTML = ico('check', 'ico-xs') + '<span>Copied</span>';
      clearTimeout(btn._copyTimer);
      btn._copyTimer = setTimeout(() => { btn.innerHTML = ico('copy', 'ico-xs') + '<span>Copy /llms.txt</span>'; }, 1800);
    }
  }else{
    showToast('Clipboard access blocked — copy from preview below', 'error');
  }
}
function downloadLlms(){
  if(!lastLlms) return;
  const blobUrl = URL.createObjectURL(new Blob([lastLlms], { type: 'text/markdown' }));
  const a = document.createElement('a');
  a.href = blobUrl;
  a.download = 'llms.txt';
  a.click();
  setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
  showToast('Downloaded llms.txt', 'ok');
}
async function pingEmbeddedSession(){
  const badge = $('authStatus');
  const onVerified = (d) => {
    applySessionShop(d.shop);
    if(badge){
      badge.className = 'pill live';
      badge.innerHTML = ico('checkCircle', 'ico-xs') + '<span>Shopify App Bridge verified · ' + esc(d.shop) + '</span>';
    }
    return true;
  };
  try{
    const autoRes = await fetch('/api/session-check');
    if(autoRes.ok) return onVerified(await autoRes.json());
  }catch{}
  const headers = await authHeaders();
  if(!headers.Authorization) return false;
  try{
    const r = await fetch('/api/session-check', { headers });
    if(r.ok) return onVerified(await r.json());
  }catch{}
  return false;
}
window.addEventListener('DOMContentLoaded', async () => {
  if(await pingEmbeddedSession()){ refreshBillingStatus(); runScan(); return; }
  setTimeout(async () => { if(await pingEmbeddedSession()){ refreshBillingStatus(); runScan(); } }, 1000);
});
</script>
</body></html>`;
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';
    const clientId = String(env?.SHOPIFY_API_KEY || DEFAULT_CLIENT_ID).trim();
    const apiVersion = env?.SHOPIFY_API_VERSION || '2026-01';
    const appHandle = env?.SHOPIFY_APP_HANDLE || DEFAULT_APP_HANDLE;

    if (path === '/health') {
      return json({
        status: 'ok',
        app: 'ultrathink-shopify-geo-recall',
        domain: 'app.eurocompliancestudio.com',
        secret_configured: Boolean(String(env?.SHOPIFY_API_SECRET || '').trim()),
        billing_usd: env?.PRO_PRICE_USD || '14.00',
        rev_share_under_1m: '0%',
      });
    }
    if (path === '/demo.mp4' && (request.method === 'GET' || request.method === 'HEAD')) {
      return proxyStaticAsset(request, ctx, {
        cacheUrl: `${url.origin}/demo.mp4`,
        sourceUrl: DEMO_MP4_SOURCE,
        contentType: 'video/mp4',
        cacheControl: 'public, max-age=86400, stale-while-revalidate=86400',
        acceptRanges: true,
        contentDisposition: 'inline; filename="ultrathink-shopify-demo.mp4"',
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
      const safeDefault = /^[a-z0-9.-]+$/i.test(shopParam) ? shopParam : 'colourpop.com';
      const managedPricingUrl = buildManagedPricingUrl(shopParam, appHandle);
      return new Response(renderAppHtmlBytes(clientId, safeDefault, managedPricingUrl, appHandle), {
        headers: {
          'content-type': 'text/html; charset=utf-8',
          'cache-control': 'private, no-store',
          'content-security-policy': buildEmbeddedCsp(shopParam),
          ...BASE_SEC_HEADERS,
        },
      });
    }
    if (path === '/api/session-check' && request.method === 'GET') {
      const auth = request.headers.get('authorization') || '';
      if (!auth.toLowerCase().startsWith('bearer ')) return json({ error: 'Missing Bearer session token', reason: 'missing_bearer' }, 401);
      const res = await verifySessionTokenJwtDetailed(auth.slice(7).trim(), clientId, env?.SHOPIFY_API_SECRET || '');
      if (!res.ok) return json({ error: 'Invalid session token', reason: res.reason }, 401);
      return json({ ok: true, shop: res.shop, auth: 'app_bridge_jwt', managed_pricing_url: buildManagedPricingUrl(res.shop, appHandle) }, 200);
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
          return json({ ...base, authenticated: true, shop: session.shop, ...(await fetchActiveAppSubscriptions(session.shop, session.accessToken, apiVersion)) });
        } catch (err) {
          const revoked = session.authMode === 'oauth_cookie' && err?.status === 401;
          return json({ ...base, authenticated: err?.status !== 401, shop: session.shop, warning: err.message }, 200, revoked ? { 'set-cookie': CLEAR_SESSION_COOKIE } : {});
        }
      }
      return json(base);
    }
    if (path === '/api/scan' && request.method === 'GET') {
      try {
        const session = await resolveAdminSession(request, env);
        if (session?.error) return json({ error: session.error }, 401);
        const shopTarget = session?.shop || url.searchParams.get('shop') || 'colourpop.com';
        const res = await scanShopifyStore(shopTarget, { accessToken: session?.accessToken, apiVersion }, ctx);
        return json(res, 200);
      } catch (err) {
        return json({ error: err.message }, 400);
      }
    }
    if (path === '/api/billing-preview' && request.method === 'GET') {
      return json(buildBillingMutation(`${url.origin}/app`, env?.PRO_PRICE_USD || '14.00', env?.TRIAL_DAYS || 7), 200);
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
      if (!shop) return json({ error: 'Shopify Admin authentication required for billing' }, 401);
      const managedPricingUrl = buildManagedPricingUrl(shop, appHandle);
      return json({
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
      if (!isValidShopDomain(shop)) return json({ error: 'Invalid .myshopify.com shop domain' }, 400);
      if (!clientId) return json({ error: 'SHOPIFY_API_KEY not configured' }, 503);
      return startOAuthRedirect(url.origin, shop, clientId);
    }
    if (path === '/auth/callback' && request.method === 'GET') {
      const shop = normalizeShopParam(url.searchParams.get('shop'));
      if (!isValidShopDomain(shop)) return json({ error: 'Invalid shop domain' }, 400);
      const secret = String(env?.SHOPIFY_API_SECRET || '').trim();
      const ok = await verifyOAuthHmac(url.searchParams, secret);
      if (!ok) return json({ error: 'Invalid Shopify OAuth HMAC signature' }, 401);
      const reqState = url.searchParams.get('state') || '';
      const cookieState = readCookie(request.headers.get('cookie') || '', STATE_COOKIE_NAME);
      const code = url.searchParams.get('code') || '';
      const isRealExchange = Boolean(code) && env?.SHOPIFY_TEST_MODE !== '1';
      const statesMatch = Boolean(cookieState && reqState) && timingSafeEqualStrings(cookieState, reqState);
      if (isRealExchange ? !statesMatch : Boolean(cookieState || reqState) && !statesMatch) {
        return json({ error: 'OAuth state mismatch' }, 403, { 'set-cookie': CLEAR_STATE_COOKIE });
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
          return json({ error: err.message }, 502, { 'set-cookie': CLEAR_STATE_COOKIE });
        }
      }
      return json(
        { status: 'oauth_hmac_verified', shop, next: `${url.origin}/app?shop=${encodeURIComponent(shop)}` },
        200,
        { 'set-cookie': CLEAR_STATE_COOKIE },
      );
    }
    if (path === '/webhooks/compliance' || path.startsWith('/webhooks/') || path.startsWith('/app/webhooks/')) {
      if (request.method !== 'POST') return json({ error: 'Method Not Allowed' }, 405);
      const cl = Number(request.headers.get('content-length') || 0);
      if (Number.isFinite(cl) && cl > MAX_WEBHOOK_BYTES) return json({ error: 'Payload Too Large' }, 413);
      const rawBytes = new Uint8Array(await request.arrayBuffer());
      if (rawBytes.byteLength > MAX_WEBHOOK_BYTES) return json({ error: 'Payload Too Large' }, 413);
      const hmac = request.headers.get('x-shopify-hmac-sha256') || '';
      if (!(await verifyWebhookHmac(rawBytes, hmac, String(env?.SHOPIFY_API_SECRET || '').trim()))) {
        return json({ error: 'Invalid webhook HMAC signature' }, 401);
      }
      return json({ ok: true, topic: request.headers.get('x-shopify-topic') || 'compliance', pii_stored: false }, 200);
    }
    return json({ error: 'Not found' }, 404);
  },
};
