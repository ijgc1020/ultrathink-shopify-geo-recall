/** Shopify Storefront + Admin GraphQL /llms.txt AI-Shopping Generator & Direct EU GPSR / US CPSC / FR RappelConso Recall Shield. */

import pkg from '../package.json' with { type: 'json' };
import { parseRetryAfterMs, parseStrictContentLength, readBoundedJson as readBoundedJsonCore } from './bounded_read.js';
import { isValidShopDomain } from './shopify_crypto.js';

import { matchCatalogRecalls, numericIdentifier, recallSnapshot } from './recall_feeds.js';
export { fetchDirectGlobalRecalls, matchCatalogRecalls } from './recall_feeds.js';

const PUBLIC_HOST_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
const BLOCKED_DOMAIN_SUFFIXES = [
  '.local', '.internal', '.intranet', '.corp', '.localhost', '.lan', '.arpa', '.eurocompliancestudio.com',
  '.nip.io', '.sslip.io', '.xip.io', '.localtest.me', '.lvh.me', '.vcap.me',
  '.traefik.me', '.localho.st', '.metadata.goog', '.rbndr.us',
];
const BLOCKED_EXACT_HOSTS = new Set([
  'eurocompliancestudio.com', 'metadata.google.internal', 'metadata.goog', 'metadata.azure.com',
  'localtest.me', 'lvh.me', 'vcap.me', 'traefik.me', 'localho.st', 'rbndr.us',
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
const PUBLIC_USER_AGENT = `Ultrathink Labs/${pkg.version} (+https://app.eurocompliancestudio.com)`;
const DEC = new TextDecoder();

const cancelBody = (resp) => resp?.body?.cancel?.().catch?.(() => {});

function isStrictOk200(response) {
  if (!response || response.status !== 200) return false;
  if (response.headers?.has?.('content-range')) return false;
  const cfMitigated = String(response.headers?.get?.('cf-mitigated') || '').trim().toLowerCase();
  return cfMitigated !== 'challenge';
}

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
  const trimmed = str.trim();
  if (!trimmed) throw new Error('Invalid public Shopify store domain');
  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed);
  let parsed;
  try {
    parsed = new URL(hasScheme ? trimmed : 'https://' + trimmed);
  } catch {
    throw new Error('Invalid public Shopify store domain');
  }
  if (
    (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') ||
    parsed.port ||
    parsed.username ||
    parsed.password
  ) {
    throw new Error('Invalid public Shopify store domain');
  }
  const withoutScheme = hasScheme ? trimmed.slice(trimmed.indexOf('://') + 3) : trimmed;
  const rawAuthority = withoutScheme.split(/[/?#]/)[0];
  if (!rawAuthority || rawAuthority.endsWith(':') || /[\\@]/.test(rawAuthority)) {
    throw new Error('Invalid public Shopify store domain');
  }
  const dom = parsed.hostname.toLowerCase();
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
  return readBoundedJsonCore(resp, maxBytes, 'Shopify response exceeds size limit');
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
      const raMs = parseRetryAfterMs(resp.headers.get('retry-after'), 1200);
      const baseMs = raMs !== null && raMs > 0 ? raMs : 120;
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
  if (!resp?.body || typeof resp.body.getReader !== 'function') {
    const cl = parseStrictContentLength(resp?.headers);
    if (cl.present && (!cl.valid || cl.value > maxBytes)) throw new Error('Response exceeds size limit');
    const text = typeof resp?.text === 'function' ? await resp.text() : '';
    return text.length > maxBytes ? text.slice(0, maxBytes) : text;
  }
  const reader = resp.body.getReader();
  const chunks = [];
  let received = 0;
  let done = false;
  try {
    while (received < maxBytes) {
      const step = await reader.read();
      if (step.done) {
        done = true;
        break;
      }
      const value = step.value;
      if (!value?.byteLength) continue;
      const slice = value.byteLength > maxBytes - received ? value.subarray(0, maxBytes - received) : value;
      chunks.push(slice);
      received += slice.byteLength;
    }
  } finally {
    if (!done) await reader.cancel().catch(() => {});
    reader.releaseLock?.();
  }
  const merged = new Uint8Array(received);
  let offset = 0;
  for (const chunk of chunks) { merged.set(chunk, offset); offset += chunk.byteLength; }
  return DEC.decode(merged);
}

const PUBLIC_PRODUCT_LIMIT = 25;
const XML_ACCEPT = 'application/xml,text/xml';
const DENIED = new Set([401, 403, 429, 451]);
const LOCALE_SITEMAP_PATH_RE = /^\/(?:[a-z]{2}(?:-[a-z]{2})?\/)?sitemap(?:_products_\d+)?\.xml$/i;
const LOCALE_PRODUCT_SITEMAP_PATH_RE = /^\/(?:[a-z]{2}(?:-[a-z]{2})?\/)?sitemap_products_\d+\.xml$/i;

function toAsciiLowerSameLength(str) {
  const lower = str.toLowerCase();
  return lower.length === str.length ? lower : str.replace(/[A-Z]+/g, (m) => m.toLowerCase());
}

/** Single-pass O(n) XML comment stripper: preserves <![CDATA[...]]> and skips <!-- ... --> (including <!-->/<!--->/unclosed). */
function stripXmlComments(xml) {
  if (!xml.includes('<!--')) return xml;
  const len = xml.length;
  const out = [];
  let pos = 0;
  let cdIdx = xml.indexOf('<![CDATA[', 0);
  while (pos < len) {
    const cIdx = xml.indexOf('<!--', pos);
    if (cIdx === -1) {
      out.push(xml.slice(pos));
      break;
    }
    if (cdIdx !== -1 && cdIdx < pos) cdIdx = xml.indexOf('<![CDATA[', pos);
    if (cdIdx !== -1 && cdIdx < cIdx) {
      const cdEnd = xml.indexOf(']]>', cdIdx + 9);
      if (cdEnd === -1) {
        out.push(xml.slice(pos));
        break;
      }
      out.push(xml.slice(pos, cdEnd + 3));
      pos = cdEnd + 3;
      continue;
    }
    if (cIdx > pos) out.push(xml.slice(pos, cIdx));
    if (cIdx + 4 < len && xml.charCodeAt(cIdx + 4) === 62) {
      pos = cIdx + 5; // <!-->
    } else if (cIdx + 5 < len && xml.charCodeAt(cIdx + 4) === 45 && xml.charCodeAt(cIdx + 5) === 62) {
      pos = cIdx + 6; // <!--->
    } else {
      const end = xml.indexOf('-->', cIdx + 4);
      if (end === -1) break; // Unclosed comment consumes to EOF
      pos = end + 3;
    }
  }
  return out.join('');
}

function isXmlWs(code) {
  return code === 32 || code === 9 || code === 10 || code === 13;
}

/** Find next non-self-closing opening tag `<tagName ...>` in strict O(n) monotonic scan. Returns contentStart or -1. */
function findOpenTagContentStart(xml, lower, openPrefix, fromPos) {
  const len = lower.length;
  const prefixLen = openPrefix.length;
  let pos = fromPos;
  while (pos < len) {
    const start = lower.indexOf(openPrefix, pos);
    if (start === -1) return -1;
    const afterName = start + prefixLen;
    if (afterName >= len) return -1;
    const ch = lower.charCodeAt(afterName);
    if (ch === 62) return afterName + 1; // '>'
    if (ch === 47) { // '/'
      pos = afterName + 1 < len && lower.charCodeAt(afterName + 1) === 62 ? afterName + 2 : afterName + 1;
      continue;
    }
    if (!isXmlWs(ch)) {
      pos = afterName;
      continue;
    }
    // Quote-aware scan for closing '>' of start tag. On EOF without '>', terminate to preserve strict O(n).
    let i = afterName + 1;
    let quote = 0;
    while (i < len) {
      const c = xml.charCodeAt(i);
      if (quote) {
        if (c === quote) quote = 0;
      } else if (c === 34 || c === 39) {
        quote = c;
      } else if (c === 62) {
        break;
      }
      i++;
    }
    if (i >= len) return -1;
    if (xml.charCodeAt(i - 1) === 47) { // self-closing <tag attr="x" />
      pos = i + 1;
      continue;
    }
    return i + 1;
  }
  return -1;
}

/** Find closing tag `</tagName>` (with optional XML whitespace before '>') in strict O(n) monotonic scan. */
function findCloseTag(lower, closePrefix, fromPos) {
  const len = lower.length;
  const prefixLen = closePrefix.length;
  let pos = fromPos;
  while (pos < len) {
    const end = lower.indexOf(closePrefix, pos);
    if (end === -1) return null;
    let j = end + prefixLen;
    while (j < len && isXmlWs(lower.charCodeAt(j))) j++;
    if (j < len && lower.charCodeAt(j) === 62) return { end, nextPos: j + 1 };
    pos = j;
  }
  return null;
}

/** Linear-time O(n) XML tag extractor — supports attributes/whitespace, skips comments, avoids re-lowercasing per block. */
function* iterXmlTagBlocks(xml, tagNameLower, preLower = null) {
  const cleanXml = preLower === null ? stripXmlComments(xml) : xml;
  const lower = preLower === null ? toAsciiLowerSameLength(cleanXml) : preLower;
  const openPrefix = '<' + tagNameLower;
  const closePrefix = '</' + tagNameLower;
  let pos = 0;
  while (pos < lower.length) {
    const contentStart = findOpenTagContentStart(cleanXml, lower, openPrefix, pos);
    if (contentStart === -1) break;
    const close = findCloseTag(lower, closePrefix, contentStart);
    if (!close) break;
    yield { raw: cleanXml.slice(contentStart, close.end), lower: lower.slice(contentStart, close.end) };
    pos = close.nextPos;
  }
}

function extractFirstXmlTag(xml, tagNameLower, preLower = null) {
  const cleanXml = preLower === null ? stripXmlComments(xml) : xml;
  const lower = preLower === null ? toAsciiLowerSameLength(cleanXml) : preLower;
  const contentStart = findOpenTagContentStart(cleanXml, lower, '<' + tagNameLower, 0);
  if (contentStart === -1) return null;
  const close = findCloseTag(lower, '</' + tagNameLower, contentStart);
  if (!close) return null;
  return cleanXml.slice(contentStart, close.end);
}

function decodeTitleWithCdata(raw) {
  let out = '';
  let pos = 0;
  while (pos < raw.length) {
    const start = raw.indexOf('<![CDATA[', pos);
    if (start === -1) {
      out += decodeXmlEntities(raw.slice(pos));
      break;
    }
    const end = raw.indexOf(']]>', start + 9);
    if (end === -1) {
      out += decodeXmlEntities(raw.slice(pos));
      break;
    }
    if (start > pos) out += decodeXmlEntities(raw.slice(pos, start));
    out += raw.slice(start + 9, end);
    pos = end + 3;
  }
  return out.trim().slice(0, 512);
}

function storeLocation(block, domain, blockLower = null) {
  const rawLoc = extractFirstXmlTag(block, 'loc', blockLower);
  const loc = rawLoc ? rawLoc.trim() : '';
  if (!loc || loc.includes('<')) return null;
  try {
    const url = new URL(loc.replace(/&amp;|&#0*38;|&#x0*26;/gi, '&'));
    if (url.protocol !== 'https:' || url.port || url.username || url.password) return null;
    if (url.hostname.replace(/^www\./, '') !== domain.replace(/^www\./, '')) return null;
    return url;
  } catch { return null; }
}

/** Follow only a product sitemap advertised by the same storefront. Keep bounded queries and canonical host intact. */
function productSitemapTarget(xml, domain) {
  const cleanXml = stripXmlComments(xml);
  const lowerXml = toAsciiLowerSameLength(cleanXml);
  for (const { raw, lower } of iterXmlTagBlocks(cleanXml, 'sitemap', lowerXml)) {
    const url = storeLocation(raw, domain, lower);
    if (url && LOCALE_PRODUCT_SITEMAP_PATH_RE.test(url.pathname) && url.search.length <= 512) {
      let host;
      try {
        host = sanitizeStoreDomain(url.hostname);
      } catch {
        continue;
      }
      if (host === url.hostname) return { host, path: url.pathname + url.search };
    }
  }
  return null;
}

function decodeXmlEntities(value) {
  return value.replace(/&(?:#([xX][0-9a-fA-F]+|[0-9]+)|apos|quot|lt|gt|amp);/g, (match, num) => {
    if (num) {
      const code = num[0] === 'x' || num[0] === 'X'
        ? Number.parseInt(num.slice(1), 16)
        : Number.parseInt(num, 10);
      if (
        !Number.isSafeInteger(code) ||
        code < 0x09 ||
        (code < 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d) ||
        (code >= 0x7f && code <= 0x9f) ||
        (code >= 0xd800 && code <= 0xdfff) ||
        code === 0xfffe ||
        code === 0xffff ||
        code > 0x10ffff
      ) {
        return match;
      }
      return String.fromCodePoint(code);
    }
    switch (match) {
      case '&apos;': return "'";
      case '&quot;': return '"';
      case '&lt;': return '<';
      case '&gt;': return '>';
      case '&amp;': return '&';
      default: return match;
    }
  });
}

function parseProductsFromSitemap(xml, domain) {
  const seen = new Set();
  const out = [];
  const cleanXml = stripXmlComments(xml);
  const lowerXml = toAsciiLowerSameLength(cleanXml);
  for (const { raw, lower } of iterXmlTagBlocks(cleanXml, 'url', lowerXml)) {
    const url = storeLocation(raw, domain, lower);
    const path = url?.pathname.match(/\/products\/([^/]+)\/?$/i);
    if (!path) continue;
    let handle;
    try { handle = decodeURIComponent(path[1]); } catch { continue; }
    if (!publishable({ handle }) || seen.has(handle)) continue;
    seen.add(handle);
    const rawTitleMatch = extractFirstXmlTag(raw, 'image:title', lower);
    const title = rawTitleMatch ? decodeTitleWithCdata(rawTitleMatch) : '';
    out.push({ id: handle, handle, title: title || handle.replace(/-/g, ' '), vendor: '', variants: [] });
    if (out.length >= MAX_SITEMAP_PRODUCTS) break;
  }
  return out;
}

async function sitemapCatalog(domain, prodStatus) {
  const indexRes = await getPublicFile(domain, '/sitemap.xml', XML_ACCEPT).catch(() => null);
  const index = indexRes?.response;
  let finalHost = indexRes?.host || domain;
  let target = { host: finalHost, path: '/sitemap_products_1.xml' };
  let products = [];
  if (isStrictOk200(index)) {
    const xml = await readBoundedText(index, MAX_SITEMAP_BYTES).catch(() => '');
    products = parseProductsFromSitemap(xml, finalHost);
    target = productSitemapTarget(xml, finalHost);
  } else {
    cancelBody(index);
    if (![404, 410].includes(index?.status)) return null;
  }
  if (!products.length && target) {
    const sitemapRes = await getPublicFile(target.host, target.path, XML_ACCEPT).catch(() => null);
    const sitemap = sitemapRes?.response;
    if (!isStrictOk200(sitemap)) {
      cancelBody(sitemap);
      return null;
    }
    finalHost = sitemapRes?.host || target.host;
    products = parseProductsFromSitemap(await readBoundedText(sitemap, MAX_SITEMAP_BYTES).catch(() => ''), finalHost);
  }
  return products.length ? { products, catalogSource: 'sitemap_products_xml', prodStatus, host: finalHost } : null;
}

function isAllowedRedirectHost(pinnedCustomApex, pinnedMyshopifyHost, fromHost, toHost) {
  if (fromHost === toHost) return true;
  const fromIsMyshopify = isValidShopDomain(fromHost);
  const toIsMyshopify = isValidShopDomain(toHost);
  if (toIsMyshopify) {
    return pinnedMyshopifyHost === null || toHost === pinnedMyshopifyHost;
  }
  const fromApex = fromHost.replace(/^www\./, '');
  const toApex = toHost.replace(/^www\./, '');
  if (!fromIsMyshopify && fromApex === toApex) return true;
  if (fromIsMyshopify) {
    return !toHost.endsWith('.myshopify.com') && (pinnedCustomApex === null || toApex === pinnedCustomApex);
  }
  return false;
}

function isAllowedRedirectPath(initialUrl, nextUrl) {
  const initPath = initialUrl.pathname.toLowerCase();
  const nextPath = nextUrl.pathname.toLowerCase();
  if (initPath === '/products.json') {
    return nextPath === '/products.json' && (nextUrl.search === '' || nextUrl.search === initialUrl.search);
  }
  if (initPath === '/llms.txt' || initPath === '/.well-known/ucp') {
    return nextPath === initPath && nextUrl.search === '';
  }
  if (initPath === '/sitemap.xml') {
    return LOCALE_SITEMAP_PATH_RE.test(nextPath) && (nextUrl.search === '' || nextUrl.search === initialUrl.search);
  }
  if (LOCALE_PRODUCT_SITEMAP_PATH_RE.test(initPath)) {
    return LOCALE_PRODUCT_SITEMAP_PATH_RE.test(nextPath) &&
      (nextUrl.search === '' || nextUrl.search === initialUrl.search) &&
      nextUrl.search.length <= 512;
  }
  return nextPath === initPath && nextUrl.search === initialUrl.search;
}

/** Storefront redirects may move between apex/www or a single pinned custom domain and a single pinned .myshopify.com store. */
async function getPublicFile(domain, path, accept) {
  const signal = AbortSignal.timeout(UPSTREAM_FETCH_TIMEOUT_MS);
  const initialUrl = new URL('https://' + domain + path);
  let url = initialUrl;
  let pinnedCustomApex = isValidShopDomain(url.hostname) ? null : url.hostname.replace(/^www\./, '');
  let pinnedMyshopifyHost = isValidShopDomain(url.hostname) ? url.hostname : null;
  for (let count = 0; count <= 3; count++) {
    const response = await fetch(url.href, {
      redirect: 'manual',
      signal,
      headers: {
        'user-agent': PUBLIC_USER_AGENT,
        'accept-language': 'en-US,en;q=0.9',
        accept,
      },
    });
    if (![301, 302, 303, 307, 308].includes(response.status)) return { response, host: url.hostname };
    cancelBody(response);
    const location = response.headers.get('location');
    if (!location) return null;
    let nextUrl;
    let nextHost;
    try {
      nextUrl = new URL(location, url);
      nextHost = sanitizeStoreDomain(nextUrl.hostname);
    } catch {
      return null;
    }
    if (
      nextUrl.protocol !== 'https:' ||
      nextUrl.username ||
      nextUrl.password ||
      nextUrl.port ||
      nextHost !== nextUrl.hostname ||
      !isAllowedRedirectHost(pinnedCustomApex, pinnedMyshopifyHost, url.hostname, nextHost) ||
      !isAllowedRedirectPath(initialUrl, nextUrl)
    ) {
      return null;
    }
    if (pinnedCustomApex === null && !isValidShopDomain(nextHost)) {
      pinnedCustomApex = nextHost.replace(/^www\./, '');
    }
    if (pinnedMyshopifyHost === null && isValidShopDomain(nextHost)) {
      pinnedMyshopifyHost = nextHost;
    }
    url = nextUrl;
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
  const prodRes = await getPublicFile(domain, '/products.json?limit=' + PUBLIC_PRODUCT_LIMIT, 'application/json').catch(() => null);
  const response = prodRes?.response;
  const host = prodRes?.host || domain;
  const prodStatus = response?.status || 0;
  if (isStrictOk200(response)) {
    try {
      const payload = await readBoundedJson(response, MAX_CATALOG_BYTES);
      if (!payload?.error && !payload?.errors && !payload?.partial && Array.isArray(payload?.products)) {
        const rows = payload.products.slice(0, PUBLIC_PRODUCT_LIMIT);
        const products = rows.filter(validProduct)
          .map((p) => ({
            id: p.id, handle: p.handle, title: p.title.slice(0, 512), vendor: String(p.vendor || '').slice(0, 256),
            variants: p.variants || [],
          }));
        if (products.length || !rows.length) {
          return { products, catalogSource: 'products_json', prodStatus, skipped: rows.length - products.length, host };
        }
      }
    } catch { /* An unreadable feed cannot be counted as an empty catalog. */ }
  } else cancelBody(response);
  // An explicit denial or rate limit ends public discovery. Never probe another path on denial.
  if ([404, 410].includes(prodStatus)) {
    const sitemap = await sitemapCatalog(host, prodStatus);
    if (sitemap) return sitemap;
  }
  return { products: [], catalogSource: 'none', prodStatus };
}

async function checkFile(domain, path, accept, maxBytes, valid, { json = false } = {}) {
  const response = (await getPublicFile(domain, path, accept).catch(() => null))?.response;
  if (!isStrictOk200(response)) {
    cancelBody(response);
    return [404, 410].includes(response?.status) ? 'missing' : 'unavailable';
  }
  if (json && /\b(?:text\/html|application\/xhtml\+xml)\b/i.test(response.headers?.get('content-type') || '')) {
    cancelBody(response);
    return 'unrecognized';
  }
  try {
    const value = json ? await readBoundedJson(response, maxBytes) : await readBoundedText(response, maxBytes);
    return valid(value) ? 'found' : 'unrecognized';
  } catch (err) {
    return json && err instanceof SyntaxError ? 'unrecognized' : 'unavailable';
  }
}

function validUcp(manifest) {
  return Boolean(manifest?.ucp && typeof manifest.ucp === 'object' && !Array.isArray(manifest.ucp));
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
  const catalog = await fetchCatalog(domain, options);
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
  const publicHost = catalog.host || domain;
  const [llms, ucp, { records, sources }] = await Promise.all([
    warmMeta && warmMeta.llms !== 'unavailable' ? warmMeta.llms : checkFile(publicHost, '/llms.txt', 'text/plain,text/markdown', MAX_LLMS_BYTES,
      (text) => /^#\s+\S/m.test(text.trim()) && !/<(?:html|!doctype|head|body)\b/i.test(text.slice(0, 400))),
    warmMeta && warmMeta.ucp !== 'unavailable' ? warmMeta.ucp : checkFile(publicHost, '/.well-known/ucp', 'application/json', MAX_MANIFEST_BYTES, validUcp, { json: true }),
    recallSnapshot(ctx),
  ]);
  if (!isProNextPage && catalog.catalogSource === 'shopify_admin_graphql' && (llms !== 'unavailable' || ucp !== 'unavailable')) {
    saveStoreMeta(domain, llms, ucp);
  }

  return buildScanReport({ domain, ...catalog, records, sources, llms, ucp });
}

export function buildScanReport({ domain, host, products, catalogSource, prodStatus, nextCursor, records, sources, llms, ucp, skipped = 0 }) {
  const linkDomain = host || domain;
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
    generated_llms_txt: listed ? generateStoreLlmsTxt(linkDomain, products) : '',
  };
}
