/** Shopify Storefront + Admin GraphQL /llms.txt AI-Shopping Generator & Direct EU GPSR / US CPSC / FR RappelConso Recall Shield. */

const PUBLIC_HOST_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
const DEFAULT_API_VERSION = '2026-01';
const ADMIN_PRODUCTS_QUERY = `query UltrathinkCatalogScan {
  products(first: 50, sortKey: UPDATED_AT, reverse: true) {
    edges {
      node {
        id
        handle
        title
        vendor
        status
        variants(first: 10) {
          edges {
            node {
              price
              sku
              barcode
              inventoryQuantity
            }
          }
        }
      }
    }
  }
}`;

export function sanitizeStoreDomain(raw) {
  const dom = String(raw || '')
    .trim()
    .replace(/^https?:\/\//i, '')
    .split(/[/?#:]/)[0]
    .toLowerCase();
  if (!PUBLIC_HOST_RE.test(dom) || /^[0-9.]+$/.test(dom) || dom.endsWith('.local') || dom.endsWith('.internal')) {
    throw new Error('Invalid public Shopify store domain');
  }
  return dom;
}

export const DEFAULT_APP_HANDLE = 'ultrathink-geo-recall-shield';

/** Build the official Shopify App Pricing (Managed Pricing) hosted plan selection URL for a merchant store. */
export function buildManagedPricingUrl(shop, appHandle = DEFAULT_APP_HANDLE) {
  const safeHandle = String(appHandle || DEFAULT_APP_HANDLE).trim().replace(/[^a-z0-9-]/gi, '') || DEFAULT_APP_HANDLE;
  const cleanShop = String(shop || '').trim().toLowerCase();
  if (/^[a-z0-9][a-z0-9-]*\.myshopify\.com$/.test(cleanShop)) {
    const storeHandle = cleanShop.replace(/\.myshopify\.com$/, '');
    return `https://admin.shopify.com/store/${storeHandle}/charges/${safeHandle}/pricing_plans`;
  }
  return `https://admin.shopify.com/charges/${safeHandle}/pricing_plans`;
}

/** Query active Managed Pricing / Billing API subscriptions via Shopify Admin GraphQL. */
export async function fetchActiveAppSubscriptions(shop, accessToken, apiVersion = DEFAULT_API_VERSION) {
  const query = `query ActiveAppSubscriptions {
    currentAppInstallation {
      activeSubscriptions {
        id
        name
        status
        test
        trialDays
        currentPeriodEnd
        createdAt
        lineItems {
          plan {
            pricingDetails {
              ... on AppRecurringPricing {
                price { amount currencyCode }
                interval
              }
            }
          }
        }
      }
    }
  }`;
  const resp = await fetch(`https://${shop}/admin/api/${apiVersion}/graphql.json`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-shopify-access-token': accessToken },
    body: JSON.stringify({ query }),
  });
  if (!resp.ok) throw new Error(`Shopify subscription query failed (${resp.status})`);
  const json = await resp.json();
  const subs = (json?.data?.currentAppInstallation?.activeSubscriptions || []).map((s) => {
    const pd = s?.lineItems?.[0]?.plan?.pricingDetails || {};
    const amount = Number(pd?.price?.amount || 0);
    return {
      id: s.id || '',
      name: s.name || 'Subscription',
      status: s.status || 'ACTIVE',
      test: Boolean(s.test),
      trialDays: Number(s.trialDays || 0),
      currentPeriodEnd: s.currentPeriodEnd || null,
      createdAt: s.createdAt || null,
      priceAmount: Number.isFinite(amount) ? amount : 0,
      currencyCode: pd?.price?.currencyCode || 'USD',
      interval: pd?.interval || 'EVERY_30_DAYS',
    };
  });
  const activePro = subs.find((s) => String(s.status).toUpperCase() === 'ACTIVE' && (s.priceAmount > 0 || /pro/i.test(s.name))) || null;
  return {
    active_subscriptions: subs,
    active_subscription: activePro || subs[0] || null,
    is_pro: Boolean(activePro),
    current_plan: activePro ? `${activePro.name} ($${activePro.priceAmount.toFixed(2)}/mo)` : 'Free Starter ($0/mo)',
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
      ) {
        confirmationUrl
        appSubscription { id status }
        userErrors { field message }
      }
    }`,
    variables: {
      name: 'Ultrathink GEO & Recall Shield Pro',
      returnUrl,
      price: Number(priceUsd),
      trialDays: Number(trialDays),
    },
  };
}

/** Exchange Shopify App Bridge Session JWT for an Admin API access token (Shopify Managed Install Token Exchange). */
export async function exchangeShopifySessionToken(shop, sessionJwt, apiKey, apiSecret) {
  const resp = await fetch(`https://${shop}/admin/oauth/access_token`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify({
      client_id: apiKey,
      client_secret: apiSecret,
      grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
      subject_token: sessionJwt,
      subject_token_type: 'urn:ietf:params:oauth:token-type:id_token',
      requested_token_type: 'urn:shopify:params:oauth:token-type:online-access-token',
    }),
  });
  if (!resp.ok) throw new Error(`Shopify token exchange failed (${resp.status})`);
  const data = await resp.json();
  if (!data?.access_token) throw new Error('Shopify token exchange returned no access_token');
  return data.access_token;
}

/** Exchange classic OAuth authorization code for a Shopify Admin access token. */
export async function exchangeOAuthCode(shop, code, apiKey, apiSecret) {
  const resp = await fetch(`https://${shop}/admin/oauth/access_token`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify({ client_id: apiKey, client_secret: apiSecret, code }),
  });
  if (!resp.ok) throw new Error(`Shopify OAuth token exchange failed (${resp.status})`);
  const data = await resp.json();
  if (!data?.access_token) throw new Error('Shopify OAuth exchange returned no access_token');
  return data.access_token;
}

/** Execute Shopify Admin GraphQL billing mutation and return Merchant confirmationUrl. */
export async function createProSubscription(shop, accessToken, returnUrl, priceUsd = '14.00', trialDays = 7, apiVersion = DEFAULT_API_VERSION) {
  const payload = buildBillingMutation(returnUrl, priceUsd, trialDays);
  const resp = await fetch(`https://${shop}/admin/api/${apiVersion}/graphql.json`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-shopify-access-token': accessToken },
    body: JSON.stringify(payload),
  });
  if (!resp.ok) throw new Error(`Shopify Billing GraphQL failed (${resp.status})`);
  const json = await resp.json();
  const out = json?.data?.appSubscriptionCreate;
  return {
    confirmationUrl: out?.confirmationUrl || null,
    subscriptionId: out?.appSubscription?.id || null,
    status: out?.appSubscription?.status || null,
    userErrors: out?.userErrors || json?.errors || [],
  };
}

/** Fetch authenticated merchant catalog products (including GTIN/EAN barcodes!) via Shopify Admin GraphQL. */
export async function fetchAdminProducts(shop, accessToken, apiVersion = DEFAULT_API_VERSION) {
  const resp = await fetch(`https://${shop}/admin/api/${apiVersion}/graphql.json`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-shopify-access-token': accessToken },
    body: JSON.stringify({ query: ADMIN_PRODUCTS_QUERY }),
  });
  if (!resp.ok) return [];
  const data = await resp.json();
  const edges = data?.data?.products?.edges || [];
  return edges.map(({ node }) => ({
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
    `> Structured catalog feed generated by Ultrathink GEO & Recall Shield (https://app.eurocompliancestudio.com) for ChatGPT Shopping, Perplexity, and Claude.`,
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

/** Fetch live official FR RappelConso (GTIN) + US CPSC safety recalls directly (avoids CF Worker-to-Worker Error 1042). */
export async function fetchDirectGlobalRecalls() {
  const sinceIso = new Date(Date.now() - 180 * 86_400_000).toISOString().slice(0, 10);
  const [frResp, usResp] = await Promise.all([
    fetch('https://data.economie.gouv.fr/api/explore/v2.1/catalog/datasets/rappelconso-v2-gtin-espaces/records?limit=25&order_by=date_publication%20desc', {
      headers: { accept: 'application/json', 'user-agent': 'UltrathinkShopifyApp/1.2' },
    }).catch(() => null),
    fetch(`https://www.saferproducts.gov/RestWebServices/Recall?format=json&RecallDateStart=${sinceIso}`, {
      headers: { accept: 'application/json', 'user-agent': 'UltrathinkShopifyApp/1.2' },
    }).catch(() => null),
  ]);

  const out = [];
  if (frResp && frResp.ok) {
    try {
      const j = await frResp.json();
      for (const r of j?.results || []) {
        out.push({
          source: 'FR_RAPPELCONSO',
          reference: r.numero_fiche || '',
          brand: r.marque_produit || '',
          product: r.libelle || '',
          gtin: String(r.gtin || ''),
          official_url: r.lien_vers_la_fiche_rappel || '',
        });
      }
    } catch {}
  }
  if (usResp && usResp.ok) {
    try {
      const arr = await usResp.json();
      for (const r of (Array.isArray(arr) ? arr : []).slice(0, 15)) {
        out.push({
          source: 'US_CPSC',
          reference: String(r.RecallNumber || r.RecallID || ''),
          brand: r.Manufacturers?.[0]?.Name || '',
          product: r.Title || r.Products?.[0]?.Name || '',
          gtin: '',
          official_url: r.URL || '',
        });
      }
    } catch {}
  }
  return out;
}

/** Match product catalog barcodes (GTIN/EAN/UPC), SKUs, and brand titles against global safety recalls. */
export function matchCatalogRecalls(products, recalls) {
  const flaggedSkus = [];
  for (const p of products) {
    const codes = (p.variants || [])
      .flatMap((v) => [v.barcode, v.sku])
      .map((c) => String(c || '').replace(/\D/g, ''))
      .filter((s) => s.length >= 8);
    const titleLow = String(p.title || '').toLowerCase();
    const vendorLow = String(p.vendor || '').toLowerCase();
    for (const rec of recalls) {
      const gtin = String(rec.gtin || '').replace(/\D/g, '');
      const brandLow = String(rec.brand || '').toLowerCase().trim();
      const gtinMatch = gtin.length >= 8 && codes.some((s) => s.includes(gtin) || gtin.includes(s));
      const brandMatch = brandLow.length >= 4 && (vendorLow === brandLow || titleLow.includes(brandLow));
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
  for (const m of [...String(xml || '').matchAll(/<url>([\s\S]*?)<\/url>/g)].slice(0, 25)) {
    const blk = m[1];
    const loc = blk.match(/<loc>([^<]+)<\/loc>/i)?.[1] || '';
    const title = blk.match(/<image:title>([\s\S]*?)<\/image:title>/i)?.[1]?.replace(/<!\[CDATA\[|\]\]>/g, '').trim() || '';
    const pm = loc.match(/\/products\/([^/?#]+)/i);
    if (!pm) continue;
    const handle = pm[1];
    out.push({
      id: handle,
      handle,
      title: title || handle.replace(/-/g, ' '),
      vendor: '',
      variants: [{ price: '0', available: true, sku: '', barcode: '' }],
    });
  }
  return out;
}

/** Run live GEO + Direct EU GPSR / US CPSC / FR RappelConso GTIN Recall Shield scan for a Shopify store. */
export async function scanShopifyStore(rawDomain, options = {}) {
  const domain = sanitizeStoreDomain(rawDomain);
  const stdHeaders = { 'accept-language': 'en-US,en;q=0.9', accept: 'application/json,text/xml,*/*' };
  const apiVersion = options.apiVersion || DEFAULT_API_VERSION;

  const [llmsResp, ucpResp, recalls] = await Promise.all([
    fetch(`https://${domain}/llms.txt`, { headers: stdHeaders }).catch(() => null),
    fetch(`https://${domain}/.well-known/ucp`, { headers: { accept: 'application/json' } }).catch(() => null),
    fetchDirectGlobalRecalls(),
  ]);

  let products = [];
  let catalogSource = 'none';
  let prodStatus = 0;

  if (options.accessToken) {
    products = await fetchAdminProducts(domain, options.accessToken, apiVersion);
    if (products.length) catalogSource = 'shopify_admin_graphql';
  }
  if (!products.length) {
    const prodResp = await fetch(`https://${domain}/products.json?limit=25`, { headers: stdHeaders }).catch(() => null);
    prodStatus = prodResp?.status || 0;
    if (prodResp && prodResp.ok) {
      try {
        const pj = await prodResp.json();
        products = Array.isArray(pj?.products) ? pj.products : [];
        if (products.length) catalogSource = 'products_json';
      } catch {}
    }
  }
  if (!products.length) {
    const smResp = await fetch(`https://${domain}/sitemap_products_1.xml`, { headers: stdHeaders }).catch(() => null);
    if (smResp && smResp.ok) {
      products = parseProductsFromSitemap(await smResp.text());
      if (products.length) catalogSource = 'sitemap_products_xml';
    }
  }

  let hasLlmsTxt = false;
  if (llmsResp && llmsResp.ok) {
    const txt = await llmsResp.text();
    hasLlmsTxt = txt.trim().length > 20 && !/<html/i.test(txt.slice(0, 200));
  }

  let hasUcpManifest = false;
  if (ucpResp && ucpResp.ok) {
    try {
      const uj = await ucpResp.json();
      hasUcpManifest = Boolean(uj && typeof uj === 'object' && uj.ucp && typeof uj.ucp === 'object');
    } catch {}
  }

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
