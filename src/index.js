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

function renderAppHtml(clientId, defaultShop = 'colourpop.com', managedPricingUrl = buildManagedPricingUrl(defaultShop), appHandle = DEFAULT_APP_HANDLE) {
  const safeAppHandle = String(appHandle || DEFAULT_APP_HANDLE).trim().replace(/[^a-z0-9-]/gi, '') || DEFAULT_APP_HANDLE;
  const safeClientId = String(clientId || '').replace(/"/g, '&quot;');
  const pricingUrl = String(managedPricingUrl || buildManagedPricingUrl(defaultShop, safeAppHandle));
  const safePricingHref = pricingUrl.replace(/"/g, '&quot;');
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <meta name="shopify-api-key" content="${safeClientId}" />
  <script src="https://cdn.shopify.com/shopifycloud/app-bridge.js"></script>
  <title>Ultrathink GEO &amp; Recall Shield — Shopify AI Shopping &amp; EU GPSR App</title>
  <style>
    :root{--bg:#070d1a;--card:#0f172a;--line:#1e293b;--fg:#f8fafc;--mut:#94a3b8;--acc:#06b6d4;--ok:#10b981;--bad:#ef4444}
    *{box-sizing:border-box} body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
    .wrap{max-width:980px;margin:0 auto;padding:28px 18px 60px}
    .brand{font-size:11px;font-weight:800;letter-spacing:.14em;color:var(--acc)}
    h1{margin:4px 0 6px;font-size:24px} .sub{color:var(--mut);margin:0 0 18px}
    .card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px;margin-bottom:16px}
    .row{display:flex;flex-wrap:wrap;gap:10px;align-items:center}
    input{flex:1;min-width:240px;background:#020617;color:#e2e8f0;border:1px solid #334155;border-radius:8px;padding:10px;font:13px ui-monospace,monospace}
    button,a.btn{display:inline-flex;align-items:center;justify-content:center;padding:10px 16px;border-radius:8px;border:1px solid #22d3ee;background:var(--acc);color:#04111d;font-weight:800;cursor:pointer;text-decoration:none;font-size:13px}
    button.sec,a.btn.sec{background:#0b1324;color:#e2e8f0;border-color:#334155}
    .kpi{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:14px 0}@media(max-width:560px){.kpi{grid-template-columns:repeat(2,1fr)}}
    .k{background:#020617;border:1px solid var(--line);border-radius:10px;padding:12px;text-align:center}
    .k b{display:block;font-size:22px;color:#38bdf8} .k span{font-size:11px;color:var(--mut)}
    .plans{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px;margin-top:12px}
    .plan{background:#020617;border:1px solid var(--line);border-radius:12px;padding:14px;display:flex;flex-direction:column;justify-content:space-between;gap:10px}
    .plan.active{border-color:#10b981;box-shadow:0 0 0 1px rgba(16,185,129,.35)}
    .plan h3{margin:0 0 4px;font-size:16px} .price{font-size:20px;font-weight:800;color:#38bdf8;margin:2px 0 6px}
    .pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:800;background:#1e293b;color:#94a3b8}
    .pill.live{background:rgba(16,185,129,.18);color:#34d399;border:1px solid rgba(16,185,129,.45)}
    pre{background:#020617;border:1px solid var(--line);border-radius:10px;padding:12px;overflow:auto;max-height:300px;font:12px/1.45 ui-monospace,monospace;color:#7dd3fc}
    .alert{background:#2a0f18;border:1px solid #7f1d1d;border-radius:10px;padding:10px 12px;margin:8px 0;font-size:13px}
    .good{color:#34d399} .bad{color:#fca5a5}
    .foot{margin-top:24px;font-size:12px;color:var(--mut);display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px}
    .foot a{color:#7dd3fc;text-decoration:none}
  </style>
</head>
<body>
<div class="wrap">
  <div class="brand">ULTRATHINK LABS · SHOPIFY PARTNER APP · APP.EUROCOMPLIANCESTUDIO.COM</div>
  <h1>GEO <code>/llms.txt</code> &amp; EU GPSR / US CPSC Recall Shield</h1>
  <p class="sub">Boost ChatGPT &amp; Perplexity shopping visibility and screen your catalog barcodes against live FR RappelConso GTIN &amp; US CPSC recalls. Free Starter ($0/mo up to 25 SKUs) · Pro Plan $14/mo (7-day free trial).</p>

  <div class="card">
    <div class="row">
      <input id="shop" value="${defaultShop}" placeholder="your-store.myshopify.com" />
      <button onclick="runScan()">Scan Catalog &amp; Generate /llms.txt</button>
      <a id="upgradeTopBtn" class="btn sec" href="${safePricingHref}" target="_top" onclick="openManagedPricing(event)">Upgrade Pro ($14/mo · 7-Day Trial)</a>
    </div>
    <div id="authStatus" style="margin-top:8px;font-size:12px;color:var(--mut)"></div>
    <div id="billingMsg" style="margin-top:6px;font-size:12px;color:#38bdf8"></div>
    <div id="out" style="margin-top:14px;color:var(--mut)">Click Scan to audit AI-Shopping GEO readiness and screen SKUs against live EU &amp; US safety recalls.</div>
  </div>

  <div class="card" id="billingCard">
    <div class="row" style="justify-content:space-between">
      <div>
        <strong style="font-size:15px">Pricing &amp; Plan Management (Shopify Managed Pricing)</strong>
        <div id="planSummary" style="font-size:12px;color:var(--mut)">Current Plan: <span class="pill live" id="planPill">Free Starter ($0/mo)</span> — Upgrade, downgrade, or resubscribe anytime directly through Shopify Billing.</div>
      </div>
      <a id="managePlansLink" class="btn sec" href="${safePricingHref}" target="_top" onclick="openManagedPricing(event)">Manage / Change Plan in Shopify</a>
    </div>
    <div class="plans">
      <div class="plan active" id="cardFree">
        <div>
          <div class="row" style="justify-content:space-between"><h3>Free Starter</h3><span class="pill live" id="freeBadge">Active</span></div>
          <div class="price">$0 / month</div>
          <div style="font-size:12px;color:var(--mut)">Up to 25 SKUs · AI-Shopping GEO score · <code>/llms.txt</code> generator · Live FR RappelConso &amp; US CPSC recall screen.</div>
        </div>
        <a id="btnChooseFree" class="btn sec" href="${safePricingHref}" target="_top" onclick="openManagedPricing(event)">Switch / Downgrade to Free</a>
      </div>
      <div class="plan" id="cardPro">
        <div>
          <div class="row" style="justify-content:space-between"><h3>Pro Plan</h3><span class="pill" id="proBadge">7-Day Free Trial</span></div>
          <div class="price">$14 / month</div>
          <div style="font-size:12px;color:var(--mut)">Unlimited catalog SKUs · Full GTIN/EAN barcode recall shield · Automated AI shopping &amp; EU GPSR compliance checks.</div>
        </div>
        <a id="btnChoosePro" class="btn" href="${safePricingHref}" target="_top" onclick="openManagedPricing(event)">Upgrade Pro ($14/mo · 7-Day Trial)</a>
      </div>
    </div>
  </div>

  <div class="foot">
    <span>Zero customer PII stored · Stateless GDPR compliant</span>
    <span><a href="https://eurocompliancestudio.com/privacy" target="_blank" rel="noopener">Privacy Policy</a> · <a href="https://eurocompliancestudio.com/terms" target="_blank" rel="noopener">Terms</a> · <a href="https://eurocompliancestudio.com/studio" target="_blank" rel="noopener">EuroCompliance Studio</a></span>
  </div>
</div>
<script>
const $ = (id) => document.getElementById(id);
const APP_HANDLE = ${safeInlineJson(safeAppHandle)};
let lastLlms = '';
let authenticatedShop = '';
let managedPricingUrl = ${safeInlineJson(pricingUrl)};
function esc(v){return String(v??'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');}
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
  if(msg) msg.innerHTML = 'Opening Shopify Managed Pricing plan picker... <a href="' + esc(target) + '" target="_top" style="color:#38bdf8;text-decoration:underline">Continue to Shopify Plans &rarr;</a>';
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
    if($('planPill')) $('planPill').textContent = d.current_plan || (pro ? 'Pro Plan ($14.00/mo · Active)' : 'Free Starter ($0/mo)');
    if($('cardFree')) $('cardFree').classList.toggle('active', !pro);
    if($('cardPro')) $('cardPro').classList.toggle('active', pro);
    if($('freeBadge')){ $('freeBadge').textContent = pro ? 'Downgrade Option' : 'Active'; $('freeBadge').className = pro ? 'pill' : 'pill live'; }
    if($('proBadge')){ $('proBadge').textContent = pro ? 'Active Plan' : '7-Day Free Trial'; $('proBadge').className = pro ? 'pill live' : 'pill'; }
    if($('upgradeTopBtn')) $('upgradeTopBtn').textContent = pro ? 'Manage / Change Plan (Pro Active)' : 'Upgrade Pro ($14/mo · 7-Day Trial)';
    if($('btnChoosePro')) $('btnChoosePro').textContent = pro ? 'Manage Active Pro Plan' : 'Upgrade Pro ($14/mo · 7-Day Trial)';
    if($('btnChooseFree')) $('btnChooseFree').textContent = pro ? 'Downgrade to Free Starter ($0/mo)' : 'Manage / Confirm Free Starter';
  }catch{}
}
async function runScan(){
  const shop = $('shop').value.trim();
  const out = $('out');
  out.textContent = 'Scanning live Shopify catalog + FR RappelConso & US CPSC safety recall feeds...';
  const headers = await authHeaders();
  const r = await fetch('/api/scan?shop=' + encodeURIComponent(shop), { headers });
  const d = await r.json();
  if(!r.ok){ out.textContent = d.error || 'Scan failed'; return; }
  lastLlms = d.generated_llms_txt || '';
  const alertsHtml = (d.recall_alerts||[]).length
    ? (d.recall_alerts||[]).map(a=>'<div class="alert"><strong>'+esc(a.product_title)+'</strong> — '+esc(a.match_reason)+' ('+esc(a.recall_source)+' '+esc(a.recall_reference)+')</div>').join('')
    : '<p class="good">Zero active GTIN or brand safety recall matches across '+Number(d.global_recalls_checked)+' live EU/US recalls.</p>';
  out.innerHTML = \`
    <div class="kpi">
      <div class="k"><b>\${Number(d.ai_shopping_geo_score)}/100</b><span>AI Shopping GEO</span></div>
      <div class="k"><b>\${Number(d.products_scanned)}</b><span>SKUs Scanned</span></div>
      <div class="k"><b class="\${d.has_llms_txt?'good':'bad'}">\${d.has_llms_txt?'LIVE':'MISSING'}</b><span>/llms.txt</span></div>
      <div class="k"><b class="\${d.recall_alerts_count?'bad':'good'}">\${Number(d.recall_alerts_count)}</b><span>Recall Alerts</span></div>
    </div>
    \${alertsHtml}
    <div class="row" style="margin:10px 0 6px;justify-content:space-between">
      <strong>Ready-to-Deploy Store /llms.txt (\${esc(d.catalog_source)})</strong>
      <div class="row"><button class="sec" onclick="copyLlms()">Copy /llms.txt</button><button class="sec" onclick="downloadLlms()">Download llms.txt</button></div>
    </div>
    <pre>\${esc(lastLlms)}</pre>\`;
}
function copyLlms(){ if(lastLlms && navigator.clipboard) navigator.clipboard.writeText(lastLlms); }
function downloadLlms(){
  if(!lastLlms) return;
  const blobUrl = URL.createObjectURL(new Blob([lastLlms], { type: 'text/markdown' }));
  const a = document.createElement('a');
  a.href = blobUrl;
  a.download = 'llms.txt';
  a.click();
  setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
}
async function pingEmbeddedSession(){
  const badge = $('authStatus');
  const onVerified = (d) => {
    applySessionShop(d.shop);
    if(badge) badge.innerHTML = '<span class="good">✓ Shopify App Bridge Connected · Session Token Verified (' + esc(d.shop) + ')</span>';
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
