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

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'access-control-allow-origin': '*', ...extraHeaders },
  });
}

function buildEmbeddedCsp(shopParam) {
  const safeShop = isValidShopDomain(shopParam) ? shopParam.toLowerCase() : '';
  const ancestors = safeShop ? `https://${safeShop} https://admin.shopify.com` : 'https://admin.shopify.com';
  return `frame-ancestors ${ancestors};`;
}

async function resolveAdminSession(request, env) {
  const apiKey = (env?.SHOPIFY_API_KEY || DEFAULT_CLIENT_ID).trim();
  const secret = String(env?.SHOPIFY_API_SECRET || '').trim();
  if (!secret) return null;

  const auth = request.headers.get('authorization') || '';
  if (auth.toLowerCase().startsWith('bearer ')) {
    const jwt = auth.slice(7).trim();
    const verified = await verifySessionTokenJwt(jwt, apiKey, secret);
    if (!verified) return { error: 'Invalid Shopify App Bridge session token' };
    try {
      const accessToken = await exchangeShopifySessionToken(verified.shop, jwt, apiKey, secret);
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

function renderAppHtml(clientId, defaultShop = 'colourpop.com', managedPricingUrl = buildManagedPricingUrl(defaultShop)) {
  const safePricingHref = String(managedPricingUrl || buildManagedPricingUrl(defaultShop)).replace(/"/g, '&quot;');
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <meta name="shopify-api-key" content="${clientId}" />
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
    .kpi{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:14px 0}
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
let lastLlms = '';
let managedPricingUrl = ${JSON.stringify(managedPricingUrl)};
function esc(v){return String(v??'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}
function derivePricingUrl(shop){
  const s = String(shop||'').trim().toLowerCase();
  if(/^[a-z0-9][a-z0-9-]*\\.myshopify\\.com$/.test(s)){
    return 'https://admin.shopify.com/store/' + s.replace(/\\.myshopify\\.com$/,'') + '/charges/${DEFAULT_APP_HANDLE}/pricing_plans';
  }
  return managedPricingUrl || 'https://admin.shopify.com/charges/${DEFAULT_APP_HANDLE}/pricing_plans';
}
function syncPricingLinks(url){
  if(!url) return;
  managedPricingUrl = url;
  for(const id of ['upgradeTopBtn','managePlansLink','btnChooseFree','btnChoosePro']){
    const el = document.getElementById(id);
    if(el) el.setAttribute('href', url);
  }
}
function openManagedPricing(ev){
  if(ev && typeof ev.preventDefault === 'function') ev.preventDefault();
  const shopVal = (document.getElementById('shop')||{}).value || '';
  const target = derivePricingUrl(shopVal);
  syncPricingLinks(target);
  const msg = document.getElementById('billingMsg');
  if(msg) msg.innerHTML = 'Opening Shopify Managed Pricing plan picker... <a href="' + esc(target) + '" target="_top" style="color:#38bdf8;text-decoration:underline">Continue to Shopify Plans &rarr;</a>';
  try{
    const win = window.open(target, '_top');
    if(win) return;
  }catch{}
  try{
    if(window.top) window.top.location.href = target;
    else window.location.href = target;
  }catch{
    window.open(target, '_blank', 'noopener');
  }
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
  const shopVal = (document.getElementById('shop')||{}).value || '';
  try{
    let r = await fetch('/api/billing/status?shop=' + encodeURIComponent(shopVal));
    if(!r.ok && headers.Authorization) r = await fetch('/api/billing/status?shop=' + encodeURIComponent(shopVal), { headers });
    if(!r.ok) return;
    const d = await r.json();
    if(d.managed_pricing_url) syncPricingLinks(d.managed_pricing_url);
    const pill = document.getElementById('planPill');
    const cardFree = document.getElementById('cardFree');
    const cardPro = document.getElementById('cardPro');
    const freeBadge = document.getElementById('freeBadge');
    const proBadge = document.getElementById('proBadge');
    const topBtn = document.getElementById('upgradeTopBtn');
    const proBtn = document.getElementById('btnChoosePro');
    const freeBtn = document.getElementById('btnChooseFree');
    if(d.is_pro){
      if(pill) pill.textContent = d.current_plan || 'Pro Plan ($14.00/mo · Active)';
      if(cardFree) cardFree.classList.remove('active');
      if(cardPro) cardPro.classList.add('active');
      if(freeBadge){ freeBadge.textContent = 'Downgrade Option'; freeBadge.className = 'pill'; }
      if(proBadge){ proBadge.textContent = 'Active Plan'; proBadge.className = 'pill live'; }
      if(topBtn) topBtn.textContent = 'Manage / Change Plan (Pro Active)';
      if(proBtn) proBtn.textContent = 'Manage Active Pro Plan';
      if(freeBtn) freeBtn.textContent = 'Downgrade to Free Starter ($0/mo)';
    }else{
      if(pill) pill.textContent = d.current_plan || 'Free Starter ($0/mo)';
      if(cardFree) cardFree.classList.add('active');
      if(cardPro) cardPro.classList.remove('active');
      if(freeBadge){ freeBadge.textContent = 'Active'; freeBadge.className = 'pill live'; }
      if(proBadge){ proBadge.textContent = '7-Day Free Trial'; proBadge.className = 'pill'; }
      if(topBtn) topBtn.textContent = 'Upgrade Pro ($14/mo · 7-Day Trial)';
      if(proBtn) proBtn.textContent = 'Upgrade Pro ($14/mo · 7-Day Trial)';
      if(freeBtn) freeBtn.textContent = 'Manage / Confirm Free Starter';
    }
  }catch{}
}
async function runScan(){
  const shop=document.getElementById('shop').value.trim();
  const out=document.getElementById('out');
  out.textContent='Scanning live Shopify catalog + FR RappelConso & US CPSC safety recall feeds...';
  const headers = await authHeaders();
  const r=await fetch('/api/scan?shop='+encodeURIComponent(shop), { headers });
  const d=await r.json();
  if(!r.ok){out.textContent=d.error||'Scan failed';return;}
  lastLlms = d.generated_llms_txt || '';
  const alertsHtml = (d.recall_alerts||[]).length
    ? (d.recall_alerts||[]).map(a=>'<div class="alert"><strong>'+esc(a.product_title)+'</strong> — '+esc(a.match_reason)+' ('+esc(a.recall_source)+' '+esc(a.recall_reference)+')</div>').join('')
    : '<p class="good">Zero active GTIN or brand safety recall matches across '+Number(d.global_recalls_checked)+' live EU/US recalls.</p>';
  out.innerHTML=\`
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
function copyLlms(){if(lastLlms && navigator.clipboard){navigator.clipboard.writeText(lastLlms);}}
function downloadLlms(){
  if(!lastLlms) return;
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([lastLlms],{type:'text/markdown'}));
  a.download='llms.txt';
  a.click();
}
async function pingEmbeddedSession(){
  const badge = document.getElementById('authStatus');
  try{
    const autoRes = await fetch('/api/session-check');
    if(autoRes.ok){
      const d = await autoRes.json();
      if(d.shop){
        const inp = document.getElementById('shop');
        if(inp && !inp.value.endsWith('.myshopify.com')) inp.value = d.shop;
        syncPricingLinks(derivePricingUrl(d.shop));
      }
      if(badge) badge.innerHTML = '<span class="good">✓ Shopify App Bridge Connected · Session Token Verified (' + esc(d.shop) + ')</span>';
      return true;
    }
  }catch{}
  const headers = await authHeaders();
  if(!headers.Authorization) return false;
  try{
    const r = await fetch('/api/session-check', { headers });
    const d = await r.json();
    if(r.ok){
      if(d.shop){
        const inp = document.getElementById('shop');
        if(inp && !inp.value.endsWith('.myshopify.com')) inp.value = d.shop;
        syncPricingLinks(derivePricingUrl(d.shop));
      }
      if(badge) badge.innerHTML = '<span class="good">✓ Shopify App Bridge Connected · Session Token Verified (' + esc(d.shop) + ')</span>';
      return true;
    }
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
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';
    const clientId = env?.SHOPIFY_API_KEY || DEFAULT_CLIENT_ID;
    const apiVersion = env?.SHOPIFY_API_VERSION || '2026-01';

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
      const range = request.headers.get('range');
      const upstream = await fetch(DEMO_MP4_SOURCE, {
        method: request.method,
        headers: range ? { range } : {},
      });
      if (!upstream.ok && upstream.status !== 206) return json({ error: 'Demo video unavailable' }, 502);
      const headers = new Headers({
        'content-type': 'video/mp4',
        'accept-ranges': 'bytes',
        'cache-control': 'public, max-age=86400',
        'content-disposition': 'inline; filename="ultrathink-shopify-demo.mp4"',
      });
      for (const h of ['content-length', 'content-range', 'etag']) {
        const v = upstream.headers.get(h);
        if (v) headers.set(h, v);
      }
      return new Response(request.method === 'HEAD' ? null : upstream.body, { status: upstream.status, headers });
    }
    const appHandle = env?.SHOPIFY_APP_HANDLE || DEFAULT_APP_HANDLE;
    if (path === '/proof-billing.png' && (request.method === 'GET' || request.method === 'HEAD')) {
      const upstream = await fetch(`${PROOF_RAW_BASE}billing_fix_proof.png`, { method: request.method });
      if (!upstream.ok) return json({ error: 'Proof image unavailable' }, 404);
      return new Response(request.method === 'HEAD' ? null : upstream.body, {
        status: 200,
        headers: { 'content-type': 'image/png', 'cache-control': 'public, max-age=3600' },
      });
    }
    if (path === '/' || path === '/app' || (path.startsWith('/app/') && !path.startsWith('/app/webhooks/'))) {
      const shopParam = url.searchParams.get('shop') || '';
      const hasEmbedded = url.searchParams.get('embedded') === '1' || url.searchParams.has('id_token');
      const hasSessionCookie = Boolean(readCookie(request.headers.get('cookie') || '', SESSION_COOKIE_NAME));
      // Shopify Automated Check: top-level install with valid shop + hmac (non-embedded, no session) immediately starts OAuth
      if (isValidShopDomain(shopParam) && url.searchParams.has('hmac') && !hasEmbedded && !hasSessionCookie) {
        const state = randomHex(16);
        const redirectUri = encodeURIComponent(`${url.origin}/auth/callback`);
        const target = `https://${shopParam}/admin/oauth/authorize?client_id=${encodeURIComponent(clientId)}&scope=read_products,read_themes&redirect_uri=${redirectUri}&state=${state}`;
        return new Response(null, {
          status: 302,
          headers: {
            location: target,
            'set-cookie': `${STATE_COOKIE_NAME}=${state}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=600`,
          },
        });
      }
      const safeDefault = /^[a-z0-9.-]+$/i.test(shopParam) ? shopParam : 'colourpop.com';
      const managedPricingUrl = buildManagedPricingUrl(shopParam, appHandle);
      return new Response(renderAppHtml(clientId, safeDefault, managedPricingUrl), {
        headers: {
          'content-type': 'text/html; charset=utf-8',
          'content-security-policy': buildEmbeddedCsp(shopParam),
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
      const shopParam = url.searchParams.get('shop') || '';
      const session = await resolveAdminSession(request, env);
      const shop = session?.shop || (isValidShopDomain(shopParam) ? shopParam.toLowerCase() : '');
      const managedPricingUrl = buildManagedPricingUrl(shop, appHandle);
      if (session?.shop && session?.accessToken) {
        try {
          const live = await fetchActiveAppSubscriptions(session.shop, session.accessToken, apiVersion);
          return json({
            ok: true,
            shop: session.shop,
            app_handle: appHandle,
            billing_mode: 'shopify_managed_pricing',
            managed_pricing_url: managedPricingUrl,
            ...live,
          }, 200);
        } catch (err) {
          return json({
            ok: true,
            shop: session.shop,
            app_handle: appHandle,
            billing_mode: 'shopify_managed_pricing',
            managed_pricing_url: managedPricingUrl,
            current_plan: 'Free Starter ($0/mo)',
            is_pro: false,
            active_subscriptions: [],
            warning: err.message,
          }, 200);
        }
      }
      return json({
        ok: true,
        shop: shop || null,
        app_handle: appHandle,
        billing_mode: 'shopify_managed_pricing',
        managed_pricing_url: managedPricingUrl,
        current_plan: 'Free Starter ($0/mo)',
        is_pro: false,
        active_subscriptions: [],
      }, 200);
    }
    if (path === '/api/scan' && request.method === 'GET') {
      try {
        const session = await resolveAdminSession(request, env);
        if (session?.error) return json({ error: session.error }, 401);
        const shopTarget = session?.shop || url.searchParams.get('shop') || 'colourpop.com';
        const res = await scanShopifyStore(shopTarget, { accessToken: session?.accessToken, apiVersion });
        return json(res, 200);
      } catch (err) {
        return json({ error: err.message }, 400);
      }
    }
    if (path === '/api/billing-preview' && request.method === 'GET') {
      return json(buildBillingMutation(`${url.origin}/app`, env?.PRO_PRICE_USD || '14.00', env?.TRIAL_DAYS || 7), 200);
    }
    if (path === '/api/billing/subscribe' && request.method === 'POST') {
      const auth = request.headers.get('authorization') || '';
      const secret = String(env?.SHOPIFY_API_SECRET || '').trim();
      let shop = '';
      if (auth.toLowerCase().startsWith('bearer ')) {
        const verified = await verifySessionTokenJwt(auth.slice(7).trim(), clientId, secret);
        if (verified?.shop) shop = verified.shop;
      }
      if (!shop) {
        const session = await resolveAdminSession(request, env);
        if (session?.shop) shop = session.shop;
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
      const shop = url.searchParams.get('shop') || '';
      if (!isValidShopDomain(shop)) return json({ error: 'Invalid .myshopify.com shop domain' }, 400);
      if (!clientId) return json({ error: 'SHOPIFY_API_KEY not configured' }, 503);
      const state = randomHex(16);
      const redirectUri = encodeURIComponent(`${url.origin}/auth/callback`);
      const target = `https://${shop}/admin/oauth/authorize?client_id=${encodeURIComponent(clientId)}&scope=read_products,read_themes&redirect_uri=${redirectUri}&state=${state}`;
      return new Response(null, {
        status: 302,
        headers: {
          location: target,
          'set-cookie': `${STATE_COOKIE_NAME}=${state}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=600`,
        },
      });
    }
    if (path === '/auth/callback' && request.method === 'GET') {
      const shop = url.searchParams.get('shop') || '';
      if (!isValidShopDomain(shop)) return json({ error: 'Invalid shop domain' }, 400);
      const secret = String(env?.SHOPIFY_API_SECRET || '').trim();
      const ok = await verifyOAuthHmac(url.searchParams, secret);
      if (!ok) return json({ error: 'Invalid Shopify OAuth HMAC signature' }, 401);
      const reqState = url.searchParams.get('state') || '';
      const cookieState = readCookie(request.headers.get('cookie') || '', STATE_COOKIE_NAME);
      if (cookieState && reqState !== cookieState) return json({ error: 'OAuth state mismatch' }, 403);
      const code = url.searchParams.get('code') || '';
      if (code && env?.SHOPIFY_TEST_MODE !== '1') {
        try {
          const accessToken = await exchangeOAuthCode(shop, code, clientId, secret);
          const sealed = await sealTokenCookie({ shop, accessToken, exp: Math.floor(Date.now() / 1000) + SESSION_TTL_SEC }, secret);
          const host = url.searchParams.get('host') || '';
          const next = `${url.origin}/app?shop=${encodeURIComponent(shop)}${host ? `&host=${encodeURIComponent(host)}` : ''}`;
          return new Response(null, {
            status: 302,
            headers: {
              location: next,
              'set-cookie': `${SESSION_COOKIE_NAME}=${encodeURIComponent(sealed)}; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=${SESSION_TTL_SEC}`,
            },
          });
        } catch (err) {
          return json({ error: err.message }, 502);
        }
      }
      return json({ status: 'oauth_hmac_verified', shop, next: `${url.origin}/app?shop=${encodeURIComponent(shop)}` }, 200);
    }
    if (path === '/webhooks/compliance' || path.startsWith('/webhooks/') || path.startsWith('/app/webhooks/')) {
      if (request.method !== 'POST') return json({ error: 'Method Not Allowed' }, 405);
      const raw = await request.text();
      const hmac = request.headers.get('x-shopify-hmac-sha256') || '';
      const valid = await verifyWebhookHmac(raw, hmac, String(env?.SHOPIFY_API_SECRET || '').trim());
      if (!valid) return json({ error: 'Invalid webhook HMAC signature' }, 401);
      return json({ ok: true, topic: request.headers.get('x-shopify-topic') || 'compliance', pii_stored: false }, 200);
    }
    return json({ error: 'Not found' }, 404);
  },
};
