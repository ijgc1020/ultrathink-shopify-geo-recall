import { createRecallMatcher } from './recall_matcher.js';

const matcher = createRecallMatcher();
export const numericIdentifier = (value) => matcher.numericIdentifier(value);
export const matchCatalogRecalls = (products, records) => matcher.matchCatalogRecalls(products, records);

/** Small independent snapshots. A failed source is never counted as an all-clear. */
const MEMORY_TTL_MS = 300_000;
const EDGE_TTL_SEC = 1800;
const RETRY_MS = 30_000;
const TIMEOUT_MS = 5000;
const DAY_MS = 86_400_000;
const CPSC_LOOKBACK_MS = 180 * DAY_MS;
const utcDay = (time) => new Date(time).toISOString().slice(0, 10);
const memory = new Map();
const inFlight = new Map();

function invalidRow(value) {
  return !value || typeof value !== 'object' || Array.isArray(value) || value.partial || value.error ||
    (value.errors && (!Array.isArray(value.errors) || value.errors.length));
}

function parseFrench(data) {
  if (invalidRow(data) || !Array.isArray(data.results) || data.results.some(invalidRow) ||
      (data.total_count > 0 && !data.results.length)) throw new Error('Unexpected RappelConso format');
  return data.results.slice(0, 25).map((record) => {
    // Only field one identifies the product. The remaining fields can include numeric lot codes and dates.
    const rows = record.identification_produits || [];
    const codes = (Array.isArray(rows) ? rows : [rows]).map((row) => String(row).split('$', 1)[0]);
    const gtins = matcher.identifiers([record.gtin, ...codes]);
    return {
      source: 'FR_RAPPELCONSO', reference: record.numero_fiche || '', brand: record.marque_produit || '',
      product: record.libelle || '', gtins, gtin: gtins[0] || '', official_url: record.lien_vers_la_fiche_rappel || '',
      published: record.date_publication || '',
    };
  });
}
function parseAmerican(data, now) {
  // The API can return HTTP 200 with a single error message masquerading as a recall.
  if (!Array.isArray(data) || data.some(record => invalidRow(record) ||
      (!record.RecallNumber && record.RecallID === 0) || /^\s*error retrieving recalls?\b/i.test(record.Title) ||
      ![record.ProductUPCs, record.Products, record.Manufacturers].some(Array.isArray) ||
      [record.ProductUPCs, record.Products, record.Manufacturers].some(field => field != null && !Array.isArray(field)))) {
    throw new Error('Unexpected CPSC format');
  }
  const today = Math.floor(now / DAY_MS) * DAY_MS;
  const recent = [];
  for (const record of data) {
    if (typeof record.RecallDate !== 'string') throw new Error('Missing CPSC date');
    const published = Date.parse(record.RecallDate);
    if (!Number.isFinite(published)) throw new Error('Invalid CPSC date');
    if (published >= today - CPSC_LOOKBACK_MS && published < today + DAY_MS) {
      recent.push({ record, published });
    }
  }
  recent.sort((a, b) => b.published - a.published);
  return recent.map(({ record }) => {
    // Current CPSC responses store UPCs separately. Keep legacy per-product UPCs too.
    const codes = [...(record.ProductUPCs || []), ...(record.Products || [])];
    const gtins = matcher.identifiers(codes.map((product) => product?.UPC));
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
    source: 'US_CPSC', name: 'CPSC', parse: parseAmerican, limit: 15,
    // Open-ended requests can return a provider error wrapped in HTTP 200.
    url: (now) => 'https://www.saferproducts.gov/RestWebServices/Recall?format=json' +
      '&RecallDateStart=' + utcDay(now - CPSC_LOOKBACK_MS) + '&RecallDateEnd=' + utcDay(now),
  },
];

function remember(snapshot) {
  memory.set(snapshot.source, snapshot);
  return snapshot;
}

async function readFeed(feed, ctx) {
  const now = Date.now();
  const memo = memory.get(feed.source);
  if (memo && now - memo.fetched_at < (memo.available ? MEMORY_TTL_MS : RETRY_MS)) return memo;

  const active = inFlight.get(feed.source);
  if (active) return active;

  const task = (async () => {
    const cache = globalThis.caches?.default;
    const key = new Request('https://cache.ultrathink.internal/recalls-v4/' + feed.source);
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
      if (response.status !== 200 || response.headers.has('content-range')) {
        response.body?.cancel().catch(() => {});
        return remember(snapshot);
      }
      const rows = feed.parse(await response.json(), now);
      snapshot.rows = rows.filter((record) => record.gtins.length || matcher.usableBrand(record.brand)).slice(0, feed.limit);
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
  })();
  inFlight.set(feed.source, task);
  try { return await task; }
  finally { if (inFlight.get(feed.source) === task) inFlight.delete(feed.source); }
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
