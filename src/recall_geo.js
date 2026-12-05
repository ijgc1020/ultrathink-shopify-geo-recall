/** Shopify Storefront + Admin GraphQL /llms.txt AI-Shopping Generator & Direct EU GPSR / US CPSC / FR RappelConso Recall Shield. */

import { isValidShopDomain } from './shopify_crypto.js';

const PUBLIC_HOST_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
const BLOCKED_DOMAIN_SUFFIXES = ['.local', '.internal', '.localhost', '.lan', '.arpa', '.eurocompliancestudio.com'];
const IGNORED_RECALL_BRANDS = new Set(['sans marque', 'n/a', 'none', 'unknown', 'generic']);
const DEFAULT_API_VERSION = '2026-01';
const ADMIN_GRAPHQL_TIMEOUT_MS = 6000;
const UPSTREAM_FETCH_TIMEOUT_MS = 5000;
const RECALL_MEM_TTL_MS = 5 * 60_000;
const RECALL_EDGE_TTL_SEC = 30 * 60;
const RECALL_CACHE_KEY = 'https://cache.ultrathink.internal/global-recalls-v1';
const MAX_LLMS_BYTES = 4096;
const MAX_SITEMAP_BYTES = 131_072;
const MAX_SITEMAP_PRODUCTS = 25;
const DEC = new TextDecoder();
let recallMemCache = { ts: 0, data: null };

const cancelBody = (resp) => resp?.body?.cancel?.().catch?.(() => {});

const ADMIN_PRODUCTS_QUERY = `query UltrathinkCatalogScan {
  products(first: 50, sortKey: UPDATED_AT, reverse: true) {
    edges { node { id handle title vendor status variants(first: 10) { edges { node { price sku barcode inventoryQuantity } } } } }
  }
}`;

const ACTIVE_SUBS_QUERY = `query ActiveAppSubscriptions {
  currentAppInstallation {
    activeSubscriptions {
      id name status test trialDays currentPeriodEnd createdAt
      lineItems { plan { pricingDetails { ... on AppRecurringPricing { price { amount currencyCode } interval } } } }
    }
  }
}`;

export const DEFAULT_APP_HANDLE = 'ultrathink-geo-recall-shield';

export function sanitizeStoreDomain(raw) {
  const str = String(raw || '');
  if (/[\r\n]/.test(str)) throw new Error('Invalid public Shopify store domain');
  const dom = str.trim().replace(/^https?:\/\//i, '').split(/[/?#:]/)[0].toLowerCase();
  if (
    !PUBLIC_HOST_RE.test(dom) ||
    /^[0-9.]+$/.test(dom) ||
    dom === 'eurocompliancestudio.com' ||
    BLOCKED_DOMAIN_SUFFIXES.some((s) => dom.endsWith(s))
  ) {
    throw new Error('Invalid public Shopify store domain');
  }
  return dom;
}

/** Build the official Shopify App Pricing (Managed Pricing) hosted plan selection URL for a merchant store. */
export function buildManagedPricingUrl(shop, appHandle = DEFAULT_APP_HANDLE) {
  const safeHandle = String(appHandle || DEFAULT_APP_HANDLE).trim().replace(/[^a-z0-9-]/gi, '') || DEFAULT_APP_HANDLE;
  const cleanShop = String(shop || '').trim().toLowerCase();
  return isValidShopDomain(cleanShop)
    ? `https://admin.shopify.com/store/${cleanShop.slice(0, -'.myshopify.com'.length)}/charges/${safeHandle}/pricing_plans`
    : `https://admin.shopify.com/charges/${safeHandle}/pricing_plans`;
}

function formatPlanPrice(amount, currencyCode, interval) {
  const suffix = String(interval || '').toUpperCase() === 'ANNUAL' ? '/yr' : '/mo';
  const code = String(currencyCode || 'USD').toUpperCase();
  return code === 'USD' ? `$${amount.toFixed(2)}${suffix}` : `${code} ${amount.toFixed(2)}${suffix}`;
}

/** Query active Managed Pricing / Billing API subscriptions via Shopify Admin GraphQL. */
export async function fetchActiveAppSubscriptions(shop, accessToken, apiVersion = DEFAULT_API_VERSION) {
  const resp = await fetch(`https://${shop}/admin/api/${apiVersion}/graphql.json`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-shopify-access-token': accessToken },
    body: JSON.stringify({ query: ACTIVE_SUBS_QUERY }),
    signal: AbortSignal.timeout(ADMIN_GRAPHQL_TIMEOUT_MS),
  });
  if (!resp.ok) {
    const err = new Error(`Shopify subscription query failed (${resp.status})`);
    err.status = resp.status;
    throw err;
  }
  const json = await resp.json();
  if (Array.isArray(json?.errors) && json.errors.length) {
    throw new Error(`Shopify subscription GraphQL error: ${json.errors.map((e) => e?.message || 'GraphQL error').join('; ')}`);
  }
  const subs = (json?.data?.currentAppInstallation?.activeSubscriptions || []).map((s) => {
    const pd = (s?.lineItems || []).find((li) => li?.plan?.pricingDetails?.price || li?.plan?.pricingDetails?.interval)?.plan?.pricingDetails || {};
    const amount = Number(pd?.price?.amount || 0);
    return {
      id: s.id || '',
      name: s.name || 'Subscription',
      status: String(s.status || ''),
      test: Boolean(s.test),
      trialDays: Number(s.trialDays || 0),
      currentPeriodEnd: s.currentPeriodEnd || null,
      createdAt: s.createdAt || null,
      priceAmount: Number.isFinite(amount) ? amount : 0,
      currencyCode: pd?.price?.currencyCode || 'USD',
      interval: pd?.interval || 'EVERY_30_DAYS',
    };
  });
  const activePro = subs.find((s) => s.status.toUpperCase() === 'ACTIVE' && (s.priceAmount > 0 || /pro/i.test(s.name))) || null;
  return {
    active_subscriptions: subs,
    active_subscription: activePro || subs[0] || null,
    is_pro: Boolean(activePro),
    current_plan: activePro
      ? `${activePro.name} (${formatPlanPrice(activePro.priceAmount, activePro.currencyCode, activePro.interval)})`
      : 'Free Starter ($0/mo)',
  };
}

/** Build Shopify Admin GraphQL mutation preview for $14/mo Pro Subscription (0% Shopify rev share under $1M lifetime). */
export function buildBillingMutation(returnUrl, priceUsd = '14.00', trialDays = 7) {
  return {
    query: `mutation CreateSub($name: String!, $returnUrl: URL!, $price: Decimal!, $trialDays: Int!) {
      appSubscriptionCreate(
        name: $name
        returnUrl: $returnUrl
        trialDays: $trialDays
        lineItems: [{ plan: { appRecurringPricingDetails: { price: { amount: $price, currencyCode: USD }, interval: EVERY_30_DAYS } } }]
      ) { confirmationUrl appSubscription { id status } userErrors { field message } }
    }`,
    variables: { name: 'Ultrathink GEO & Recall Shield Pro', returnUrl, price: Number(priceUsd), trialDays: Number(trialDays) },
  };
}

async function postShopifyOAuthToken(shop, body, errLabel) {
  const resp = await fetch(`https://${shop}/admin/oauth/access_token`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(ADMIN_GRAPHQL_TIMEOUT_MS),
  });
  if (!resp.ok) throw new Error(`${errLabel} failed (${resp.status})`);
  const data = await resp.json();
  if (!data?.access_token) throw new Error(`${errLabel} returned no access_token`);
  return data.access_token;
}

/** Exchange Shopify App Bridge Session JWT for an Admin API access token (Shopify Managed Install Token Exchange). */
export function exchangeShopifySessionToken(shop, sessionJwt, apiKey, apiSecret) {
  return postShopifyOAuthToken(
    shop,
    {
      client_id: apiKey,
      client_secret: apiSecret,
      grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
      subject_token: sessionJwt,
      subject_token_type: 'urn:ietf:params:oauth:token-type:id_token',
      requested_token_type: 'urn:shopify:params:oauth:token-type:online-access-token',
    },
    'Shopify token exchange',
  );
}

/** Exchange classic OAuth authorization code for a Shopify Admin access token. */
export function exchangeOAuthCode(shop, code, apiKey, apiSecret) {
  return postShopifyOAuthToken(shop, { client_id: apiKey, client_secret: apiSecret, code }, 'Shopify OAuth token exchange');
}

/** Fetch authenticated merchant catalog products (including GTIN/EAN barcodes!) via Shopify Admin GraphQL. */
export async function fetchAdminProducts(shop, accessToken, apiVersion = DEFAULT_API_VERSION) {
  const resp = await fetch(`https://${shop}/admin/api/${apiVersion}/graphql.json`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-shopify-access-token': accessToken },
    body: JSON.stringify({ query: ADMIN_PRODUCTS_QUERY }),
    signal: AbortSignal.timeout(ADMIN_GRAPHQL_TIMEOUT_MS),
  });
  if (!resp.ok) return [];
  const data = await resp.json();
  return (data?.data?.products?.edges || []).map(({ node }) => ({
    id: node.id,
    handle: node.handle,
    title: node.title,
    vendor: node.vendor || '',
    status: node.status || 'ACTIVE',
    variants: (node.variants?.edges || []).map((ve) => ({
      price: ve.node.price || '0',
      sku: ve.node.sku || '',
      barcode: ve.node.barcode || '',
      available: typeof ve.node.inventoryQuantity === 'number' ? ve.node.inventoryQuantity > 0 : true,
    })),
  }));
}

/** Generate an AI-Shopping spec-compliant /llms.txt Markdown index from Shopify catalog products. */
export function generateStoreLlmsTxt(domain, products) {
  const lines = [
    `# ${domain} — AI Shopping & Product Catalog Index`,
    '',
    '> Structured catalog feed generated by Ultrathink GEO & Recall Shield (https://app.eurocompliancestudio.com) for ChatGPT Shopping, Perplexity, and Claude.',
    '',
    `## Featured Catalog (${products.length} Products)`,
  ];
  for (const p of products.slice(0, 50)) {
    const prices = (p.variants || []).map((v) => Number(v.price || 0)).filter((n) => Number.isFinite(n) && n > 0);
    const priceStr = prices.length ? `$${Math.min(...prices).toFixed(2)}` : 'See store';
    const avail = (p.variants || []).some((v) => v.available !== false) ? 'In Stock' : 'Out of Stock';
    lines.push(`- [${p.title || 'Product'}](https://${domain}/products/${p.handle || ''}) — ${priceStr} (${avail})${p.vendor ? ` · Brand: ${p.vendor}` : ''}`);
  }
  lines.push('', '## Store Policies & Feeds', `- [Storefront](https://${domain})`, `- [Sitemap](https://${domain}/sitemap.xml)`);
  return lines.join('\n') + '\n';
}

async function readBoundedText(resp, maxBytes) {
  if (!resp?.body || typeof resp.body.getReader !== 'function') return (await resp.text()).slice(0, maxBytes);
  const reader = resp.body.getReader();
  const chunks = [];
  let received = 0;
  try {
    while (received < maxBytes) {
      const { done, value } = await reader.read();
      if (done) break;
      const slice = value.byteLength > maxBytes - received ? value.subarray(0, maxBytes - received) : value;
      chunks.push(slice);
      received += slice.byteLength;
    }
  } finally {
    reader.cancel().catch(() => {});
  }
  const merged = new Uint8Array(received);
  let offset = 0;
  for (const chunk of chunks) { merged.set(chunk, offset); offset += chunk.byteLength; }
  return DEC.decode(merged);
}

/** Fetch live official FR RappelConso (GTIN) + US CPSC safety recalls with 5m isolate + 30m edge cache. */
export async function fetchDirectGlobalRecalls(ctx = null) {
  const now = Date.now();
  if (recallMemCache.data && now - recallMemCache.ts < RECALL_MEM_TTL_MS) return recallMemCache.data.slice();

  const edgeCache = typeof caches !== 'undefined' && caches?.default ? caches.default : null;
  const cacheReq = edgeCache ? new Request(RECALL_CACHE_KEY) : null;
  if (edgeCache && cacheReq) {
    try {
      const hit = await edgeCache.match(cacheReq);
      const cached = hit ? await hit.json() : null;
      if (Array.isArray(cached) && cached.length > 0) {
        recallMemCache = { ts: now, data: cached };
        return cached.slice();
      }
    } catch {}
  }

  const sinceIso = new Date(now - 180 * 86_400_000).toISOString().slice(0, 10);
  const reqOpts = { headers: { accept: 'application/json', 'user-agent': 'UltrathinkShopifyApp/1.2' }, signal: AbortSignal.timeout(UPSTREAM_FETCH_TIMEOUT_MS) };
  const [frResp, usResp] = await Promise.all([
    fetch('https://data.economie.gouv.fr/api/explore/v2.1/catalog/datasets/rappelconso-v2-gtin-espaces/records?limit=25&order_by=date_publication%20desc', reqOpts).catch(() => null),
    fetch(`https://www.saferproducts.gov/RestWebServices/Recall?format=json&RecallDateStart=${sinceIso}`, reqOpts).catch(() => null),
  ]);

  const out = [];
  if (frResp?.ok) {
    try {
      for (const r of (await frResp.json())?.results || []) {
        out.push({ source: 'FR_RAPPELCONSO', reference: r.numero_fiche || '', brand: r.marque_produit || '', product: r.libelle || '', gtin: String(r.gtin || ''), official_url: r.lien_vers_la_fiche_rappel || '' });
      }
    } catch {}
  } else cancelBody(frResp);

  if (usResp?.ok) {
    try {
      const arr = await usResp.json();
      for (const r of (Array.isArray(arr) ? arr : []).slice(0, 15)) {
        out.push({ source: 'US_CPSC', reference: String(r.RecallNumber || r.RecallID || ''), brand: r.Manufacturers?.[0]?.Name || '', product: r.Title || r.Products?.[0]?.Name || '', gtin: '', official_url: r.URL || '' });
      }
    } catch {}
  } else cancelBody(usResp);

  if (out.length > 0) {
    recallMemCache = { ts: Date.now(), data: out };
    if (edgeCache && cacheReq) {
      const putPromise = Promise.resolve()
        .then(() => edgeCache.put(cacheReq, new Response(JSON.stringify(out), { headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': `public, max-age=${RECALL_EDGE_TTL_SEC}` } })))
        .catch(() => {});
      if (typeof ctx?.waitUntil === 'function') ctx.waitUntil(putPromise);
      else await putPromise;
    }
  }
  return out.slice();
}

/** Match product catalog barcodes (GTIN/EAN/UPC), SKUs, and brand titles against global safety recalls. */
export function matchCatalogRecalls(products, recalls) {
  const normalizedRecalls = [];
  for (const rec of recalls || []) {
    const gtin = String(rec.gtin || '').replace(/\D/g, '');
    const brandLow = String(rec.brand || '').toLowerCase().trim();
    const validGtin = gtin.length >= 8 ? gtin : '';
    const validBrand = brandLow.length >= 4 && !IGNORED_RECALL_BRANDS.has(brandLow) ? brandLow : '';
    if (validGtin || validBrand) normalizedRecalls.push({ rec, gtin: validGtin, brandLow: validBrand });
  }
  if (!normalizedRecalls.length) return [];

  const flaggedSkus = [];
  for (const p of products || []) {
    const codes = (p.variants || []).flatMap((v) => [v.barcode, v.sku]).map((c) => String(c || '').replace(/\D/g, '')).filter((s) => s.length >= 8);
    const titleLow = String(p.title || '').toLowerCase();
    const vendorLow = String(p.vendor || '').toLowerCase().trim();
    for (const { rec, gtin, brandLow } of normalizedRecalls) {
      const gtinMatch = Boolean(gtin) && codes.some((s) => s.includes(gtin) || gtin.includes(s));
      const brandMatch = Boolean(brandLow) && (vendorLow === brandLow || titleLow.includes(brandLow));
      if (gtinMatch || brandMatch) {
        flaggedSkus.push({
          product_id: String(p.id || ''),
          product_title: p.title || '',
          match_reason: gtinMatch ? `GTIN Match (${gtin})` : `Brand Recall Overlap (${rec.brand})`,
          recall_source: rec.source,
          recall_reference: rec.reference,
          recall_product: rec.product,
          official_url: rec.official_url,
        });
      }
    }
  }
  return flaggedSkus;
}

/** Parse Shopify product handles from sitemap_products_1.xml when /products.json is disabled or bot-walled. */
function parseProductsFromSitemap(xml) {
  const out = [];
  for (const m of String(xml || '').matchAll(/<url>([\s\S]*?)<\/url>/g)) {
    const blk = m[1];
    const pm = (blk.match(/<loc>([^<]+)<\/loc>/i)?.[1] || '').match(/\/products\/([^/?#]+)/i);
    if (!pm) continue;
    const handle = pm[1];
    const title = blk.match(/<image:title>([\s\S]*?)<\/image:title>/i)?.[1]?.replace(/<!\[CDATA\[|\]\]>/g, '').trim() || '';
    out.push({ id: handle, handle, title: title || handle.replace(/-/g, ' '), vendor: '', variants: [{ price: '0', available: true, sku: '', barcode: '' }] });
    if (out.length >= MAX_SITEMAP_PRODUCTS) break;
  }
  return out;
}

async function fetchCatalog(domain, options, stdHeaders) {
  if (options.accessToken) {
    const products = await fetchAdminProducts(domain, options.accessToken, options.apiVersion || DEFAULT_API_VERSION);
    if (products.length) return { products, catalogSource: 'shopify_admin_graphql', prodStatus: 0 };
  }

  const prodResp = await fetch(`https://${domain}/products.json?limit=25`, {
    headers: stdHeaders,
    signal: AbortSignal.timeout(UPSTREAM_FETCH_TIMEOUT_MS),
  }).catch(() => null);
  const prodStatus = prodResp?.status || 0;
  if (prodResp?.ok) {
    try {
      const pj = await prodResp.json();
      const products = Array.isArray(pj?.products) ? pj.products : [];
      if (products.length) return { products, catalogSource: 'products_json', prodStatus };
    } catch {}
  } else cancelBody(prodResp);

  const smResp = await fetch(`https://${domain}/sitemap_products_1.xml`, {
    headers: stdHeaders,
    signal: AbortSignal.timeout(UPSTREAM_FETCH_TIMEOUT_MS),
  }).catch(() => null);
  if (smResp?.ok) {
    const products = parseProductsFromSitemap(await readBoundedText(smResp, MAX_SITEMAP_BYTES));
    if (products.length) return { products, catalogSource: 'sitemap_products_xml', prodStatus };
  } else cancelBody(smResp);

  return { products: [], catalogSource: 'none', prodStatus };
}

/** Run live GEO + Direct EU GPSR / US CPSC / FR RappelConso GTIN Recall Shield scan for a Shopify store. */
export async function scanShopifyStore(rawDomain, options = {}, ctx = null) {
  const domain = sanitizeStoreDomain(rawDomain);
  const stdHeaders = { 'accept-language': 'en-US,en;q=0.9', accept: 'application/json,text/xml,*/*' };

  const [llmsResp, ucpResp, recalls, { products, catalogSource, prodStatus }] = await Promise.all([
    fetch(`https://${domain}/llms.txt`, { headers: stdHeaders, signal: AbortSignal.timeout(UPSTREAM_FETCH_TIMEOUT_MS) }).catch(() => null),
    fetch(`https://${domain}/.well-known/ucp`, { headers: { accept: 'application/json' }, signal: AbortSignal.timeout(UPSTREAM_FETCH_TIMEOUT_MS) }).catch(() => null),
    fetchDirectGlobalRecalls(ctx),
    fetchCatalog(domain, options, stdHeaders),
  ]);

  let hasLlmsTxt = false;
  if (llmsResp?.ok) {
    const txt = await readBoundedText(llmsResp, MAX_LLMS_BYTES);
    hasLlmsTxt = txt.trim().length > 20 && !/<html/i.test(txt.slice(0, 200));
  } else cancelBody(llmsResp);

  let hasUcpManifest = false;
  if (ucpResp?.ok) {
    try {
      const uj = await ucpResp.json();
      hasUcpManifest = Boolean(uj && typeof uj === 'object' && uj.ucp && typeof uj.ucp === 'object');
    } catch {}
  } else cancelBody(ucpResp);

  const flaggedSkus = matchCatalogRecalls(products, recalls);
  const llmsDraft = generateStoreLlmsTxt(domain, products);
  const geoScore = Math.min(100, 30 + (hasLlmsTxt ? 30 : 0) + (hasUcpManifest ? 15 : 0) + (products.length > 0 ? 15 : 0) + (flaggedSkus.length === 0 ? 10 : 0));

  return {
    store_domain: domain,
    authenticated_admin: Boolean(options.accessToken && catalogSource === 'shopify_admin_graphql'),
    catalog_source: catalogSource,
    products_http_status: prodStatus,
    products_scanned: products.length,
    has_llms_txt: hasLlmsTxt,
    has_ucp_manifest: hasUcpManifest,
    ai_shopping_geo_score: geoScore,
    global_recalls_checked: recalls.length,
    recall_alerts_count: flaggedSkus.length,
    recall_alerts: flaggedSkus,
    generated_llms_txt: llmsDraft,
  };
}
