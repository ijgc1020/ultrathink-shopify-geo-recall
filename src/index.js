/** Ultrathink GEO & Recall Shield — Production Cloudflare Worker Shopify App (0% Rev Share <$1M). */

import { buildBillingMutation, scanShopifyStore } from './recall_geo.js';
import { isValidShopDomain, verifyOAuthHmac, verifyWebhookHmac } from './shopify_crypto.js';

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'access-control-allow-origin': '*' },
  });
}

function renderAppHtml(origin, defaultShop = 'colourpop.com') {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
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
    button{padding:10px 16px;border-radius:8px;border:1px solid #22d3ee;background:var(--acc);color:#04111d;font-weight:800;cursor:pointer}
    .kpi{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:14px 0}
    .k{background:#020617;border:1px solid var(--line);border-radius:10px;padding:12px;text-align:center}
    .k b{display:block;font-size:22px;color:#38bdf8} .k span{font-size:11px;color:var(--mut)}
    pre{background:#020617;border:1px solid var(--line);border-radius:10px;padding:12px;overflow:auto;max-height:300px;font:12px/1.45 ui-monospace,monospace;color:#7dd3fc}
    .good{color:#34d399} .bad{color:#fca5a5}
  </style>
</head>
<body>
<div class="wrap">
  <div class="brand">ULTRATHINK LABS · SHOPIFY PARTNER APP</div>
  <h1>GEO <code>/llms.txt</code> &amp; EU GPSR / US CPSC Recall Shield</h1>
  <p class="sub">Boost ChatGPT/Perplexity shopping visibility and screen your catalog against live FR RappelConso GTIN, US CPSC &amp; EU RASFF recalls. Free up to 25 SKUs · Pro $14/mo (7-day trial).</p>

  <div class="card">
    <div class="row">
      <input id="shop" value="${defaultShop}" placeholder="your-store.myshopify.com" />
      <button onclick="runScan()">Scan Catalog &amp; Generate /llms.txt</button>
    </div>
    <div id="out" style="margin-top:14px;color:var(--mut)">Enter any Shopify storefront to test live AI-Shopping GEO &amp; global recall screening.</div>
  </div>
</div>
<script>
function esc(v){return String(v??'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}
async function runScan(){
  const shop=document.getElementById('shop').value.trim();
  const out=document.getElementById('out');
  out.textContent='Scanning live Shopify catalog + EU/US safety recall feeds...';
  const r=await fetch('/api/scan?shop='+encodeURIComponent(shop));
  const d=await r.json();
  if(!r.ok){out.textContent=d.error||'Scan failed';return;}
  out.innerHTML=\`
    <div class="kpi">
      <div class="k"><b>\${Number(d.ai_shopping_geo_score)}/100</b><span>AI Shopping GEO</span></div>
      <div class="k"><b>\${Number(d.products_scanned)}</b><span>SKUs Scanned</span></div>
      <div class="k"><b class="\${d.has_llms_txt?'good':'bad'}">\${d.has_llms_txt?'LIVE':'MISSING'}</b><span>/llms.txt</span></div>
      <div class="k"><b class="\${d.recall_alerts_count?'bad':'good'}">\${Number(d.recall_alerts_count)}</b><span>Recall Alerts</span></div>
    </div>
    <strong>Ready-to-Deploy Store /llms.txt</strong>
    <pre>\${esc(d.generated_llms_txt)}</pre>\`;
}
</script>
</body></html>`;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';
    const apiBase = env?.ULTRATHINK_API_BASE || 'https://ultrathink-api-gateway.ijgc1020pr.workers.dev';

    if (path === '/health') {
      return json({ status: 'ok', app: 'ultrathink-shopify-geo-recall', billing_usd: env?.PRO_PRICE_USD || '14.00', rev_share_under_1m: '0%' });
    }
    if (path === '/' || path === '/app') {
      const shopParam = url.searchParams.get('shop') || 'colourpop.com';
      const safeDefault = /^[a-z0-9.-]+$/i.test(shopParam) ? shopParam : 'colourpop.com';
      return new Response(renderAppHtml(url.origin, safeDefault), { headers: { 'content-type': 'text/html; charset=utf-8' } });
    }
    if (path === '/api/scan' && request.method === 'GET') {
      try {
        const res = await scanShopifyStore(url.searchParams.get('shop') || 'colourpop.com', apiBase);
        return json(res, 200);
      } catch (err) {
        return json({ error: err.message }, 400);
      }
    }
    if (path === '/api/billing-preview' && request.method === 'GET') {
      return json(buildBillingMutation(`${url.origin}/app`, env?.PRO_PRICE_USD || '14.00', env?.TRIAL_DAYS || 7), 200);
    }
    if (path === '/auth' && request.method === 'GET') {
      const shop = url.searchParams.get('shop') || '';
      if (!isValidShopDomain(shop)) return json({ error: 'Invalid .myshopify.com shop domain' }, 400);
      const clientId = env?.SHOPIFY_API_KEY || '';
      if (!clientId) return json({ error: 'SHOPIFY_API_KEY secret not yet configured' }, 503);
      const redirectUri = encodeURIComponent(`${url.origin}/auth/callback`);
      return Response.redirect(`https://${shop}/admin/oauth/authorize?client_id=${encodeURIComponent(clientId)}&scope=read_products,read_themes&redirect_uri=${redirectUri}`, 302);
    }
    if (path === '/auth/callback' && request.method === 'GET') {
      const shop = url.searchParams.get('shop') || '';
      if (!isValidShopDomain(shop)) return json({ error: 'Invalid shop domain' }, 400);
      const ok = await verifyOAuthHmac(url.searchParams, env?.SHOPIFY_API_SECRET || '');
      if (!ok) return json({ error: 'Invalid Shopify OAuth HMAC signature' }, 401);
      return json({ status: 'oauth_hmac_verified', shop, next: `${url.origin}/app?shop=${encodeURIComponent(shop)}` }, 200);
    }
    if (path === '/webhooks/compliance' || path.startsWith('/webhooks/')) {
      if (request.method !== 'POST') return json({ error: 'Method Not Allowed' }, 405);
      const raw = await request.text();
      const hmac = request.headers.get('x-shopify-hmac-sha256') || '';
      const valid = await verifyWebhookHmac(raw, hmac, env?.SHOPIFY_API_SECRET || '');
      if (!valid) return json({ error: 'Invalid webhook HMAC signature' }, 401);
      // Stateless zero-storage app holds zero customer PII to export or redact
      return json({ ok: true, topic: request.headers.get('x-shopify-topic') || 'compliance', pii_stored: false }, 200);
    }
    return json({ error: 'Not found' }, 404);
  },
};
