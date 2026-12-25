/** Shopify Storefront + Admin GraphQL /llms.txt AI-Shopping Generator & Direct EU GPSR / US CPSC / FR RappelConso Recall Shield. */

import { isValidShopDomain } from './shopify_crypto.js';

import { matchCatalogRecalls, numericIdentifier, recallSnapshot } from './recall_feeds.js';
export { fetchDirectGlobalRecalls, matchCatalogRecalls } from './recall_feeds.js';

const PUBLIC_HOST_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
const BLOCKED_DOMAIN_SUFFIXES = [
  '.local', '.internal', '.localhost', '.lan', '.arpa', '.eurocompliancestudio.com',
  '.nip.io', '.sslip.io', '.xip.io', '.localtest.me', '.lvh.me', '.vcap.me', '.metadata.goog',
];
const BLOCKED_EXACT_HOSTS = new Set([
  'eurocompliancestudio.com', 'metadata.google.internal', 'metadata.goog',
  'localtest.me', 'lvh.me', 'vcap.me',
]);
const DEFAULT_API_VERSION = '2026-10';
const ADMIN_GRAPHQL_TIMEOUT_MS = 6000;
const UPSTREAM_FETCH_TIMEOUT_MS = 5000;
const MAX_CATALOG_BYTES = 4 * 1024 * 1024;
const MAX_SHOPIFY_JSON_BYTES = 2 * 1024 * 1024;
const MAX_MANIFEST_BYTES = 65_536;
const MAX_LLMS_BYTES = 4096;
const MAX_SITEMAP_BYTES = 131_072;
const MAX_SITEMAP_PRODUCTS = 25;
const DEC = new TextDecoder();

const cancelBody = (resp) => resp?.body?.cancel?.().catch?.(() => {});

const ADMIN_PRODUCTS_QUERY = `query UltrathinkCatalogScan($after: String) {
  shop { currencyCode }
  products(first: 50, after: $after, sortKey: UPDATED_AT, reverse: true) {
    pageInfo { hasNextPage endCursor }
    edges { node {
      id handle title vendor status onlineStoreUrl
      variants(first: 10) {
        pageInfo { hasNextPage }
        edges { node { price sku barcode availableForSale } }
      }
    } }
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
    dom.length > 253 || !PUBLIC_HOST_RE.test(dom) || !/[a-z]/.test(dom.split('.').at(-1)) ||
    /^0x[0-9a-f]+$/.test(dom.split('.').at(-1)) ||
    /^[0-9.]+$/.test(dom) ||
    BLOCKED_EXACT_HOSTS.has(dom) ||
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

async function readBoundedJson(resp, maxBytes = MAX_SHOPIFY_JSON_BYTES) {
  const cl = Number(resp?.headers?.get?.('content-length') || 0);
  if (Number.isFinite(cl) && cl > maxBytes) {
    cancelBody(resp);
    throw new Error('Shopify response exceeds size limit');
  }
  if (!resp?.body || typeof resp.body.getReader !== 'function') {
    const text = await resp.text();
    if (new TextEncoder().encode(text).byteLength > maxBytes) throw new Error('Shopify response exceeds size limit');
    return JSON.parse(text);
  }
  const reader = resp.body.getReader();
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
        throw new Error('Shopify response exceeds size limit');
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
  for (const chunk of chunks) { merged.set(chunk, offset); offset += chunk.byteLength; }
  return JSON.parse(DEC.decode(merged));
}

async function fetchAdminGraphql(shop, accessToken, apiVersion, payload) {
  const url = `https://${shop}/admin/api/${apiVersion}/graphql.json`;
  const body = JSON.stringify(payload);
  const headers = { 'content-type': 'application/json', 'x-shopify-access-token': accessToken };
  const signal = AbortSignal.timeout(ADMIN_GRAPHQL_TIMEOUT_MS);
  const withJitter = (baseMs) => Math.min(1500, baseMs + Math.floor(Math.random() * 120));
  for (let attempt = 0; attempt < 2; attempt++) {
    let resp;
    try {
      resp = await fetch(url, { method: 'POST', redirect: 'error', headers, body, signal });
    } catch (err) {
      if (attempt === 0 && err?.name !== 'AbortError' && err?.name !== 'TimeoutError') {
        await new Promise((r) => setTimeout(r, withJitter(120)));
        continue;
      }
      throw err;
    }
    const retryableHttp = resp.status === 0 || resp.status === 429 || resp.status === 502 || resp.status === 503 || resp.status === 504;
    if (retryableHttp && attempt === 0) {
      const ra = Number(resp.headers.get('retry-after'));
      const baseMs = Number.isFinite(ra) && ra > 0 ? Math.min(1200, Math.round(ra * 1000)) : 120;
      cancelBody(resp);
      await new Promise((r) => setTimeout(r, withJitter(baseMs)));
      continue;
    }
    if (!resp.ok) return { ok: false, status: resp.status, resp, json: null };
    const json = await readBoundedJson(resp, MAX_SHOPIFY_JSON_BYTES);
    const throttled = Array.isArray(json?.errors) && json.errors.length > 0 &&
      json.errors.every((e) => e?.extensions?.code === 'THROTTLED');
    if (throttled && attempt === 0) {
      await new Promise((r) => setTimeout(r, withJitter(200)));
      continue;
    }
    return { ok: true, status: resp.status, resp, json };
  }
  return { ok: false, status: 503, resp: null, json: null };
}

/** Query active Managed Pricing / Billing API subscriptions via Shopify Admin GraphQL. */
export async function fetchActiveAppSubscriptions(shop, accessToken, apiVersion = DEFAULT_API_VERSION) {
  const { ok, status, resp, json } = await fetchAdminGraphql(shop, accessToken, apiVersion, { query: ACTIVE_SUBS_QUERY });
  if (!ok) {
    cancelBody(resp);
    const err = new Error(`Shopify subscription query failed (${status})`);
    err.status = status;
    throw err;
  }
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
    method: 'POST', redirect: 'error',
    headers: { 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(ADMIN_GRAPHQL_TIMEOUT_MS),
  });
  if (!resp.ok) {
    cancelBody(resp);
    throw new Error(`${errLabel} failed (${resp.status})`);
  }
  const data = await readBoundedJson(resp, MAX_SHOPIFY_JSON_BYTES);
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

/** A single page. The Worker verifies the session and plan before accepting continuation requests. */
async function fetchAdminPage(shop, accessToken, apiVersion, after = null) {
  const { ok, status, resp, json: data } = await fetchAdminGraphql(shop, accessToken, apiVersion, {
    query: ADMIN_PRODUCTS_QUERY,
    variables: { after },
  });
  if (!ok || status !== 200) {
    cancelBody(resp);
    const err = new Error('Shopify Admin could not load products');
    err.status = status;
    throw err;
  }
  const connection = data?.data?.products;
  if (data.partial || data.error || (data.errors && (!Array.isArray(data.errors) || data.errors.length)) ||
      !Array.isArray(connection?.edges) || connection.edges.some(({ node }) =>
        typeof node?.title !== 'string' || !node.title.trim() || typeof node.handle !== 'string' || !node.handle.trim() ||
        !Array.isArray(node.variants?.edges) || node.variants.edges.some(({ node: v }) => !validVariant(v)))) {
    throw new Error('Incomplete Shopify catalog response');
  }
  const products = connection.edges.map(({ node }) => ({
    id: node.id, handle: node.handle, title: node.title, vendor: node.vendor || '',
    status: node.status, publicListing: Boolean(node.onlineStoreUrl && node.status === 'ACTIVE'),
    moreVariants: Boolean(node.variants?.pageInfo?.hasNextPage),
    currency: data.data.shop?.currencyCode || '',
    variants: (node.variants?.edges || []).map(({ node: variant }) => ({
      price: variant.price, sku: variant.sku || '', barcode: variant.barcode || '', available: variant.availableForSale,
    })),
  }));
  const nextCursor = connection.pageInfo?.hasNextPage ? connection.pageInfo.endCursor : null;
  return { products, nextCursor, catalogSource: 'shopify_admin_graphql', prodStatus: status };
}

function markdownText(value) {
  return String(value ?? '').replace(/[\r\n\t]+/g, ' ').trim().replace(/[\\[\]<>*`_]/g, '\\$&');
}

function publishable(product) {
  return product.publicListing !== false && (!product.status || product.status === 'ACTIVE') &&
    typeof product.handle === 'string' && /^[\p{L}\p{M}\p{N}_-]+$/u.test(product.handle);
}

/** Only public listings belong in an export. Never assume a currency or stock level. */
export function generateStoreLlmsTxt(domain, products) {
  const listings = products.filter(publishable);
  const lines = [
    `# ${domain} — Product catalog`, '',
    '> Selected storefront listings. Confirm current prices and availability on each product page.',
    '', `## Products (${listings.length})`,
  ];
  for (const product of listings) {
    const variants = product.variants || [];
    const prices = variants.map((v) => Number(v.price)).filter((n) => Number.isFinite(n) && n > 0);
    const details = [markdownText(product.vendor)];
    if (prices.length && /^[A-Z]{3}$/.test(product.currency || '') && !product.moreVariants) {
      details.push(`From ${product.currency} ${Math.min(...prices).toFixed(2)}`);
    }
    if (variants.some((variant) => variant.available === true)) details.push('Available');
    else if (variants.length && !product.moreVariants && variants.every((variant) => variant.available === false)) details.push('Unavailable');
    const detail = details.filter(Boolean).join(' · ');
    lines.push(`- [${markdownText(product.title) || 'Product'}](https://${domain}/products/${encodeURIComponent(product.handle)})${detail ? ' — ' + detail : ''}`);
  }
  lines.push('', '## Store links', `- [Storefront](https://${domain})`, `- [Sitemap](https://${domain}/sitemap.xml)`);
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

const PUBLIC_PRODUCT_LIMIT = 25;
const XML_ACCEPT = 'application/xml,text/xml';
const DENIED = new Set([401, 403, 429, 451]);

function storeLocation(block, domain) {
  const loc = block.match(/<loc>\s*([^<]+?)\s*<\/loc>/i)?.[1];
  if (!loc) return null;
  try {
    const url = new URL(loc.replace(/&amp;/g, '&'));
    if (url.protocol !== 'https:' || url.port || url.username || url.password) return null;
    if (url.hostname.replace(/^www\./, '') !== domain.replace(/^www\./, '')) return null;
    return url;
  } catch { return null; }
}

/** Follow only a product sitemap advertised by the same storefront. Keep bounded queries intact. */
function productSitemapPath(xml, domain) {
  for (const [, block] of xml.matchAll(/<sitemap>([\s\S]*?)<\/sitemap>/gi)) {
    const url = storeLocation(block, domain);
    if (url && /^\/(?:[a-z]{2}(?:-[a-z]{2})?\/)?sitemap_products_\d+\.xml$/i.test(url.pathname) && url.search.length <= 512) {
      return url.pathname + url.search;
    }
  }
  return null;
}

function decodeXmlEntities(value) {
  return value
    .replace(/&apos;|&#39;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&');
}

function parseProductsFromSitemap(xml, domain) {
  const seen = new Set();
  const out = [];
  for (const [, block] of xml.matchAll(/<url>([\s\S]*?)<\/url>/gi)) {
    const url = storeLocation(block, domain);
    const path = url?.pathname.match(/\/products\/([^/]+)\/?$/i);
    if (!path) continue;
    let handle;
    try { handle = decodeURIComponent(path[1]); } catch { continue; }
    if (!publishable({ handle }) || seen.has(handle)) continue;
    seen.add(handle);
    const rawTitle = block.match(/<image:title>([\s\S]*?)<\/image:title>/i)?.[1]?.replace(/<!\[CDATA\[|\]\]>/g, '');
    const title = rawTitle ? decodeXmlEntities(rawTitle).trim().slice(0, 512) : '';
    out.push({ id: handle, handle, title: title || handle.replace(/-/g, ' '), vendor: '', variants: [] });
    if (out.length >= MAX_SITEMAP_PRODUCTS) break;
  }
  return out;
}

async function sitemapCatalog(domain, prodStatus) {
  const indexRes = await getPublicFile(domain, '/sitemap.xml', XML_ACCEPT).catch(() => null);
  const index = indexRes?.response;
  const host = indexRes?.host || domain;
  let path = '/sitemap_products_1.xml';
  let products = [];
  if (index?.ok) {
    const xml = await readBoundedText(index, MAX_SITEMAP_BYTES).catch(() => '');
    products = parseProductsFromSitemap(xml, host);
    path = productSitemapPath(xml, host);
  } else {
    cancelBody(index);
    if (![404, 410].includes(index?.status)) return null;
  }
  if (!products.length && path) {
    const sitemapRes = await getPublicFile(host, path, XML_ACCEPT).catch(() => null);
    const sitemap = sitemapRes?.response;
    if (!sitemap?.ok) {
      cancelBody(sitemap);
      return null;
    }
    const finalHost = sitemapRes?.host || host;
    products = parseProductsFromSitemap(await readBoundedText(sitemap, MAX_SITEMAP_BYTES).catch(() => ''), finalHost);
  }
  return products.length ? { products, catalogSource: 'sitemap_products_xml', prodStatus } : null;
}

/** Storefront redirects may move between a custom domain and a Shopify domain. Revalidate every hop. */
async function getPublicFile(domain, path, accept) {
  const signal = AbortSignal.timeout(UPSTREAM_FETCH_TIMEOUT_MS);
  let url = new URL('https://' + domain + path);
  for (let count = 0; count <= 3; count++) {
    const response = await fetch(url.href, {
      redirect: 'manual', signal, headers: { 'accept-language': 'en-US,en;q=0.9', accept },
    });
    if (![301, 302, 303, 307, 308].includes(response.status)) return { response, host: url.hostname };
    cancelBody(response);
    const location = response.headers.get('location');
    if (!location) return null;
    url = new URL(location, url);
    if (url.protocol !== 'https:' || url.username || url.password || url.port || sanitizeStoreDomain(url.hostname) !== url.hostname) return null;
  }
  return null;
}

function validVariant(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function validProduct(product) {
  return typeof product?.title === 'string' && product.title.trim() &&
    typeof product.handle === 'string' && product.handle.trim() &&
    (product.variants === undefined || (Array.isArray(product.variants) && product.variants.every(validVariant)));
}

async function fetchCatalog(domain, options) {
  if (options.accessToken) {
    try {
      return await fetchAdminPage(domain, options.accessToken, options.apiVersion || DEFAULT_API_VERSION, options.after);
    } catch (err) {
      // A public fallback would look like a completed admin scan while hiding variants and barcodes.
      throw Object.assign(new Error('Shopify Admin could not load this catalog. Reopen the app in Shopify and try again.'), {
        code: 'ADMIN_CATALOG_UNAVAILABLE',
        ...(err?.status ? { status: err.status } : {}),
      });
    }
  }
  const response = (await getPublicFile(domain, '/products.json?limit=' + PUBLIC_PRODUCT_LIMIT, 'application/json').catch(() => null))?.response;
  const prodStatus = response?.status || 0;
  if (prodStatus === 200 && !response.headers.has('content-range')) {
    try {
      const payload = JSON.parse(await readBoundedText(response, MAX_CATALOG_BYTES));
      if (!payload?.error && !payload?.errors && !payload?.partial && Array.isArray(payload?.products)) {
        const rows = payload.products.slice(0, PUBLIC_PRODUCT_LIMIT);
        const products = rows.filter(validProduct)
          .map((p) => ({
            id: p.id, handle: p.handle, title: p.title.slice(0, 512), vendor: String(p.vendor || '').slice(0, 256),
            variants: p.variants || [],
          }));
        if (products.length || !rows.length) {
          return { products, catalogSource: 'products_json', prodStatus, skipped: rows.length - products.length };
        }
      }
    } catch { /* An unreadable feed cannot be counted as an empty catalog. */ }
  } else cancelBody(response);
  // An explicit denial or rate limit ends public discovery. Never probe another path on denial.
  if ([404, 410].includes(prodStatus)) {
    const sitemap = await sitemapCatalog(domain, prodStatus);
    if (sitemap) return sitemap;
  }
  return { products: [], catalogSource: 'none', prodStatus };
}

async function checkFile(domain, path, accept, maxBytes, valid) {
  const response = (await getPublicFile(domain, path, accept).catch(() => null))?.response;
  if (!response?.ok) {
    cancelBody(response);
    return [404, 410].includes(response?.status) ? 'missing' : 'unavailable';
  }
  try {
    const text = await readBoundedText(response, maxBytes);
    return valid(text) ? 'found' : 'unrecognized';
  } catch { return 'unavailable'; }
}

function validUcp(text) {
  try {
    const manifest = JSON.parse(text);
    return Boolean(manifest?.ucp && typeof manifest.ucp === 'object' && !Array.isArray(manifest.ucp));
  } catch { return false; }
}

const STORE_META_CACHE = new Map();
const STORE_META_TTL_MS = 300_000;
const STORE_META_MAX = 128;

function saveStoreMeta(domain, llms, ucp) {
  const now = Date.now();
  if (STORE_META_CACHE.size >= STORE_META_MAX) {
    for (const [k, v] of STORE_META_CACHE) if (v.expMs <= now) STORE_META_CACHE.delete(k);
    if (STORE_META_CACHE.size >= STORE_META_MAX) STORE_META_CACHE.delete(STORE_META_CACHE.keys().next().value);
  }
  STORE_META_CACHE.set(domain, { llms, ucp, expMs: now + STORE_META_TTL_MS });
}

export async function scanShopifyStore(rawDomain, options = {}, ctx = null) {
  const domain = sanitizeStoreDomain(rawDomain);
  const isProNextPage = Boolean(options.after) && Boolean(options.accessToken);
  let catalog;
  let prefetchedSnapshot = null;
  if (isProNextPage) {
    prefetchedSnapshot = recallSnapshot(ctx);
    prefetchedSnapshot.catch(() => {});
    catalog = await fetchCatalog(domain, options);
  } else {
    catalog = await fetchCatalog(domain, options);
  }
  if (catalog.catalogSource === 'none') {
    const denied = DENIED.has(catalog.prodStatus);
    return {
      store_domain: domain, scanned_at: new Date().toISOString(), catalog_source: 'none',
      products_http_status: catalog.prodStatus, catalog_status: 'unavailable', screening_performed: false,
      code: denied ? 'PUBLIC_CATALOG_RESTRICTED' : 'PUBLIC_CATALOG_UNAVAILABLE',
      error: denied ? 'The storefront declined the public catalog request. No products were screened.'
        : 'The public catalog could not be loaded. No products were screened.',
      products_scanned: 0, variants_truncated_count: 0, ai_shopping_geo_score: null, global_recalls_checked: 0,
      recall_alerts_count: null, generated_llms_txt: '',
      llms_status: 'unavailable', ucp_status: 'unavailable',
      readiness: { partial: false, status: 'unavailable', verified_points: 0, verified_max: 0, score_range: [0, 0], unverified_checks: [] },
    };
  }
  if (!catalog.products.length) {
    const empty = buildScanReport({ domain, ...catalog, records: [], sources: [], llms: 'unavailable', ucp: 'unavailable' });
    return { ...empty, ai_shopping_geo_score: null, score_breakdown: null, recall_alerts_count: null };
  }
  const cachedMeta = isProNextPage ? STORE_META_CACHE.get(domain) : null;
  const warmMeta = cachedMeta && cachedMeta.expMs > Date.now() ? cachedMeta : null;
  const [llms, ucp, { records, sources }] = await Promise.all([
    warmMeta && warmMeta.llms !== 'unavailable' ? warmMeta.llms : checkFile(domain, '/llms.txt', 'text/plain,text/markdown', MAX_LLMS_BYTES,
      (text) => /^#\s+\S/m.test(text.trim()) && !/<(?:html|!doctype|head|body)\b/i.test(text.slice(0, 400))),
    warmMeta && warmMeta.ucp !== 'unavailable' ? warmMeta.ucp : checkFile(domain, '/.well-known/ucp', 'application/json', MAX_MANIFEST_BYTES, validUcp),
    prefetchedSnapshot || recallSnapshot(ctx),
  ]);
  if (!isProNextPage && catalog.catalogSource === 'shopify_admin_graphql' && (llms !== 'unavailable' || ucp !== 'unavailable')) {
    saveStoreMeta(domain, llms, ucp);
  }

  return buildScanReport({ domain, ...catalog, records, sources, llms, ucp });
}

export function buildScanReport({ domain, products, catalogSource, prodStatus, nextCursor, records, sources, llms, ucp, skipped = 0 }) {
  const alerts = matchCatalogRecalls(products, records);
  const alertCounts = new Int32Array(products.length);
  for (let i = 0; i < alerts.length; i++) alertCounts[alerts[i].product_index]++;
  const rows = products.map((product, index) => ({
    title: product.title, exportable: publishable(product),
    variants: product.variants.length, more_variants: Boolean(product.moreVariants),
    barcodes: product.variants.filter((variant) => numericIdentifier(variant.barcode)).length,
    alerts: alertCounts[index],
  }));
  const listed = rows.filter((row) => row.exportable).length;
  const coded = rows.filter((row) => row.barcodes).length;
  const variantsTruncatedCount = rows.filter((row) => row.more_variants).length;
  const unverifiedChecks = [];
  if (llms === 'unavailable') unverifiedChecks.push('/llms.txt');
  if (ucp === 'unavailable') unverifiedChecks.push('/.well-known/ucp');
  // This rubric estimates data readiness only. Recall mentions are never a ranking signal.
  const points = {
    listings: rows.length ? Math.round(40 * listed / rows.length) : 0,
    identifiers: rows.length ? Math.round(20 * coded / rows.length) : 0,
    llms: llms === 'unavailable' ? null : (llms === 'found' ? 25 : 0),
    ucp: ucp === 'unavailable' ? null : (ucp === 'found' ? 15 : 0),
  };
  const verifiedPoints = rows.length
    ? points.listings + points.identifiers + (points.llms || 0) + (points.ucp || 0)
    : 0;
  const verifiedMax = rows.length
    ? 60 + (llms === 'unavailable' ? 0 : 25) + (ucp === 'unavailable' ? 0 : 15)
    : 0;
  const unverifiedPoints = rows.length ? 100 - verifiedMax : 0;
  const readiness = {
    partial: Boolean(rows.length && unverifiedChecks.length),
    status: !rows.length ? 'empty' : unverifiedChecks.length ? 'partial' : 'complete',
    verified_points: verifiedPoints,
    verified_max: verifiedMax,
    score_range: rows.length ? [verifiedPoints, verifiedPoints + unverifiedPoints] : [0, 0],
    unverified_checks: rows.length ? unverifiedChecks : [],
  };
  return {
    store_domain: domain, scanned_at: new Date().toISOString(),
    authenticated_admin: catalogSource === 'shopify_admin_graphql',
    catalog_source: catalogSource, products_http_status: prodStatus,
    catalog_status: !rows.length ? 'empty' : skipped || catalogSource === 'sitemap_products_xml' ? 'partial' : 'available',
    skipped_products: skipped, screening_performed: Boolean(rows.length && records.length),
    products_scanned: products.length, products_for_export: listed, products_with_barcodes: coded,
    variants_truncated_count: variantsTruncatedCount,
    product_checks: rows, next_cursor: nextCursor || null,
    has_llms_txt: llms === 'found', has_ucp_manifest: ucp === 'found',
    llms_status: llms, ucp_status: ucp, score_breakdown: points, readiness,
    ai_shopping_geo_score: verifiedPoints,
    global_recalls_checked: records.length, recall_sources: sources,
    recall_alerts_count: alerts.length, recall_alerts: alerts,
    generated_llms_txt: listed ? generateStoreLlmsTxt(domain, products) : '',
  };
}
