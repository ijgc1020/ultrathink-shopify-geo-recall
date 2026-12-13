/** Small independent snapshots. A failed source is never counted as an all-clear. */
const MEMORY_TTL_MS = 300_000;
const EDGE_TTL_SEC = 1800;
const RETRY_MS = 30_000;
const TIMEOUT_MS = 5000;
const DAY_MS = 86_400_000;
const IGNORED_BRANDS = new Set(['sans marque', 'none', 'unknown', 'generic', 'no brand', 'non renseigne']);
const memory = new Map();

function normalizeBrand(value) {
  return String(value ?? '').normalize('NFKD').replace(/\p{M}/gu, '').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
}

export function numericIdentifier(raw) {
  const value = String(raw ?? '').trim();
  if (!/^\d[\d -]*$/.test(value)) return '';
  const code = value.replace(/[ -]/g, '');
  return [8, 12, 13, 14].includes(code.length) && !/^0+$/.test(code) ? code : '';
}
function identifiers(values) {
  return [...new Set(values.map(numericIdentifier).filter(Boolean))];
}

function parseFrench(data) {
  if (!Array.isArray(data?.results)) throw new Error('Unexpected RappelConso format');
  return data.results.slice(0, 25).map((record) => {
    // Only field one identifies the product. The remaining fields can include numeric lot codes and dates.
    const rows = record.identification_produits || [];
    const codes = (Array.isArray(rows) ? rows : [rows]).map((row) => String(row).split('$', 1)[0]);
    const gtins = identifiers([record.gtin, ...codes]);
    return {
      source: 'FR_RAPPELCONSO', reference: record.numero_fiche || '', brand: record.marque_produit || '',
      product: record.libelle || '', gtins, gtin: gtins[0] || '', official_url: record.lien_vers_la_fiche_rappel || '',
      published: record.date_publication || '',
    };
  });
}
function parseAmerican(data) {
  if (!Array.isArray(data)) throw new Error('Unexpected CPSC format');
  return data.slice(0, 15).map((record) => {
    const gtins = identifiers((record.Products || []).map((product) => product.UPC));
    return {
      source: 'US_CPSC', reference: String(record.RecallNumber || record.RecallID || ''),
      brand: record.Manufacturers?.[0]?.Name || '', product: record.Title || record.Products?.[0]?.Name || '',
      gtins, gtin: gtins[0] || '', official_url: record.URL || '', published: record.RecallDate || '',
    };
  });
}

const feeds = [
  {
    source: 'FR_RAPPELCONSO', name: 'RappelConso', parse: parseFrench,
    url: () => 'https://data.economie.gouv.fr/api/explore/v2.1/catalog/datasets/rappelconso-v2-gtin-espaces/records?limit=25&order_by=date_publication%20desc',
  },
  {
    source: 'US_CPSC', name: 'CPSC', parse: parseAmerican,
    url: (now) => 'https://www.saferproducts.gov/RestWebServices/Recall?format=json&RecallDateStart=' + new Date(now - 180 * DAY_MS).toISOString().slice(0, 10),
  },
];

function usableBrand(value) {
  const brand = normalizeBrand(value);
  return brand.length >= 4 && !IGNORED_BRANDS.has(brand) ? brand : '';
}

function remember(snapshot) {
  memory.set(snapshot.source, snapshot);
  return snapshot;
}

async function readFeed(feed, ctx) {
  const now = Date.now();
  const memo = memory.get(feed.source);
  if (memo && now - memo.fetched_at < (memo.available ? MEMORY_TTL_MS : RETRY_MS)) return memo;

  const cache = globalThis.caches?.default;
  const key = new Request('https://cache.ultrathink.internal/recalls-v3/' + feed.source);
  if (cache) {
    try {
      const item = await cache.match(key);
      const stored = item && await item.json();
      if (stored?.source === feed.source && Array.isArray(stored.rows) && now - stored.fetched_at < EDGE_TTL_SEC * 1000) {
        return remember(stored);
      }
    } catch { /* A cache miss must fall through to the source. */ }
  }

  const snapshot = { source: feed.source, name: feed.name, fetched_at: now, available: false, rows: [] };
  try {
    const response = await fetch(feed.url(now), {
      headers: { accept: 'application/json', 'user-agent': 'UltrathinkShopifyApp/2.0' },
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (!response.ok) {
      response.body?.cancel().catch(() => {});
      return remember(snapshot);
    }
    const rows = feed.parse(await response.json());
    snapshot.rows = rows.filter((record) => record.gtins.length || usableBrand(record.brand));
    snapshot.available = true;
  } catch { return remember(snapshot); }

  if (cache && snapshot.rows.length) {
    const save = Promise.resolve().then(() => cache.put(key, Response.json(snapshot, {
      headers: { 'cache-control': 'public, max-age=' + EDGE_TTL_SEC },
    }))).catch(() => {});
    if (ctx?.waitUntil) ctx.waitUntil(save);
    else await save;
  }
  return remember(snapshot);
}

export async function recallSnapshot(ctx) {
  const snapshots = await Promise.all(feeds.map((feed) => readFeed(feed, ctx)));
  return {
    sources: snapshots.map(({ rows, ...info }) => ({
      ...info, notices: rows.length, with_barcodes: rows.filter((r) => r.gtins.length).length,
    })),
    records: snapshots.flatMap(({ rows }) => rows.map((row) => ({ ...row, gtins: [...row.gtins] }))),
  };
}

export async function fetchDirectGlobalRecalls(ctx) {
  return (await recallSnapshot(ctx)).records;
}

export function matchCatalogRecalls(products, recalls) {
  const notices = (recalls || []).map((record) => ({
    record, brand: usableBrand(record.brand), codes: identifiers((Array.isArray(record.gtins) && record.gtins.length) ? record.gtins : [record.gtin]),
  }));
  const matches = [];
  for (const [index, product] of (products || []).entries()) {
    const variants = product.variants || [];
    const barcodes = new Set(identifiers(variants.map((variant) => variant.barcode)).map((code) => code.padStart(14, '0')));
    const skus = new Set(identifiers(variants.map((variant) => variant.sku)));
    const title = ' ' + normalizeBrand(product.title) + ' ';
    const vendor = normalizeBrand(product.vendor);
    for (const { record, brand, codes } of notices) {
      const barcode = codes.find((code) => barcodes.has(code.padStart(14, '0')));
      const sku = codes.find((code) => skus.has(code));
      const brandMatch = brand && (vendor === brand || title.includes(' ' + brand + ' '));
      if (!barcode && !sku && !brandMatch) continue;
      matches.push({
        product_index: index, product_id: String(product.id || ''), product_title: product.title || '',
        match_kind: barcode ? 'barcode' : sku ? 'sku' : 'brand',
        match_reason: barcode ? `GTIN Match (${barcode})` : sku ? `Numeric SKU overlap (${sku})` : `Brand overlap (${record.brand})`,
        recall_source: record.source, recall_reference: record.reference, recall_product: record.product,
        official_url: record.official_url, published: record.published || '',
      });
    }
  }
  const rank = { barcode: 0, sku: 1, brand: 2 };
  return matches.sort((a, b) => rank[a.match_kind] - rank[b.match_kind]);
}
