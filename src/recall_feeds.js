import { parseRetryAfterMs, readBoundedJson } from './bounded_read.js';
import { L2_SCHEMA_VERSION, buildVerifiedL2Response, deletePoisonedL2, verifyL2Envelope } from './l2_envelope.js';
import { createRecallMatcher } from './recall_matcher.js';

export { L2_SCHEMA_VERSION };
export const RECALL_L2_CACHE_PREFIX = 'https://app.eurocompliancestudio.com/__edge_cache/recalls-v5/';

const matcher = createRecallMatcher();
export const numericIdentifier = (value) => matcher.numericIdentifier(value);
export const matchCatalogRecalls = (products, records) => matcher.matchCatalogRecalls(products, records);

/** Small independent snapshots. A failed source is never counted as an all-clear. */
const MEMORY_TTL_MS = 300_000;
const EDGE_TTL_SEC = 1800;
const STALE_IF_ERROR_SEC = 3600;
const STALE_IF_ERROR_MS = STALE_IF_ERROR_SEC * 1000;
const RETRY_MS = 30_000;
const TIMEOUT_MS = 5000;
const DAY_MS = 86_400_000;
const CPSC_INITIAL_LOOKBACK_MS = 45 * DAY_MS;
const CPSC_FALLBACK_LOOKBACK_MS = 180 * DAY_MS;
const RETRYABLE_FEED_STATUSES = new Set([0, 429, 502, 503, 504]);
const utcDay = (time) => new Date(time).toISOString().slice(0, 10);
const memory = new Map();

function jitteredDelayMs(retryAfterHeader, baseMs = 80) {
  const raMs = parseRetryAfterMs(retryAfterHeader, 1000);
  const base = raMs !== null && raMs > 0 ? raMs : baseMs;
  return Math.min(1200, base + Math.floor(Math.random() * 80));
}

export function stripSelectParam(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    if (!parsed.searchParams.has('select')) return null;
    parsed.searchParams.delete('select');
    return parsed.toString();
  } catch {
    return null;
  }
}

export async function fetchFeedWithRetry(url, source = '') {
  let activeUrl = url;
  let transientRetries = 0;
  let schemaDriftRetried = false;
  while (true) {
    let response;
    try {
      response = await fetch(activeUrl, {
        headers: { accept: 'application/json', 'user-agent': 'UltrathinkShopifyApp/2.0' },
        redirect: 'manual',
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
    } catch (err) {
      if (transientRetries === 0 && err?.name !== 'AbortError' && err?.name !== 'TimeoutError') {
        transientRetries++;
        await new Promise((r) => setTimeout(r, jitteredDelayMs(null, 80)));
        continue;
      }
      throw err;
    }
    const cfMitigated = String(response.headers?.get?.('cf-mitigated') || '').trim().toLowerCase();
    if (cfMitigated === 'challenge') {
      response.body?.cancel?.().catch?.(() => {});
      throw new Error('Recall feed blocked by challenge');
    }
    if (response.type === 'opaqueredirect' || (response.status >= 300 && response.status < 400)) {
      response.body?.cancel?.().catch?.(() => {});
      throw new Error(`Recall feed redirect rejected (${response.status || 'opaque'})`);
    }
    if (response.status === 400 && !schemaDriftRetried) {
      const strippedUrl = stripSelectParam(activeUrl);
      if (strippedUrl) {
        schemaDriftRetried = true;
        response.body?.cancel?.().catch?.(() => {});
        console.error(JSON.stringify({
          ts: new Date().toISOString(),
          level: 'warn',
          event: 'self_healed_schema_drift',
          source: source || 'unknown',
          status: 400,
          action: 'stripped_select_projection',
        }));
        activeUrl = strippedUrl;
        continue;
      }
    }
    if (RETRYABLE_FEED_STATUSES.has(response.status) && transientRetries === 0) {
      transientRetries++;
      const waitMs = jitteredDelayMs(response.headers?.get?.('retry-after'), 80);
      response.body?.cancel?.().catch?.(() => {});
      await new Promise((r) => setTimeout(r, waitMs));
      continue;
    }
    return response;
  }
}

const MAX_FEED_BYTES = 2 * 1024 * 1024;

async function readBoundedFeedJson(response, maxBytes = MAX_FEED_BYTES) {
  return readBoundedJson(response, maxBytes, 'Recall feed exceeds byte cap');
}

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
function parseAmerican(data, now, limit, lookbackMs = CPSC_FALLBACK_LOOKBACK_MS) {
  // The API can return HTTP 200 with a single error message masquerading as a recall.
  if (!Array.isArray(data) || data.some(record => invalidRow(record) ||
      (!record.RecallNumber && (record.RecallID === 0 || record.RecallID === '0')) || /^\s*error retrieving recalls?\b/i.test(record.Title) ||
      ![record.ProductUPCs, record.Products, record.Manufacturers].some(Array.isArray) ||
      [record.ProductUPCs, record.Products, record.Manufacturers].some(field => field != null && !Array.isArray(field)))) {
    throw new Error('Unexpected CPSC format');
  }
  const today = Math.floor(now / DAY_MS) * DAY_MS;
  const recent = [];
  for (const record of data) {
    if (typeof record.RecallDate !== 'string') throw new Error('Missing CPSC date');
    const rawDate = record.RecallDate.trim();
    const isoDate = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?$/.test(rawDate) ? rawDate + 'Z' : rawDate;
    const published = Date.parse(isoDate);
    if (!Number.isFinite(published)) throw new Error('Invalid CPSC date');
    if (published >= today - lookbackMs && published < today + DAY_MS) {
      recent.push({ record, published, isoDate });
    }
  }
  recent.sort((a, b) => b.published - a.published);
  const out = [];
  for (const { record, isoDate } of recent) {
    // Current CPSC responses store UPCs separately. Keep legacy per-product UPCs too.
    const codes = [...(record.ProductUPCs || []), ...(record.Products || [])];
    const gtins = matcher.identifiers(codes.map((product) => product?.UPC));
    const brand = (record.Manufacturers || []).find((m) => matcher.usableBrand(m?.Name))?.Name || '';
    if (!gtins.length && !brand) continue;
    out.push({
      source: 'US_CPSC', reference: String(record.RecallNumber || record.RecallID || ''),
      brand, product: record.Title || record.Products?.[0]?.Name || '',
      gtins, gtin: gtins[0] || '', official_url: record.URL || '', published: isoDate,
    });
    if (limit && out.length >= limit) break;
  }
  return out;
}

const feeds = [
  {
    source: 'FR_RAPPELCONSO', name: 'RappelConso', parse: parseFrench,
    url: () => 'https://data.economie.gouv.fr/api/explore/v2.1/catalog/datasets/rappelconso-v2-gtin-espaces/records?limit=25&order_by=date_publication%20desc&select=identification_produits,numero_fiche,marque_produit,libelle,lien_vers_la_fiche_rappel,date_publication',
  },
  {
    source: 'US_CPSC', name: 'CPSC', parse: parseAmerican, limit: 15,
    initialLookbackMs: CPSC_INITIAL_LOOKBACK_MS,
    fallbackLookbackMs: CPSC_FALLBACK_LOOKBACK_MS,
    // Open-ended requests can return a provider error wrapped in HTTP 200.
    url: (now, lookbackMs = CPSC_INITIAL_LOOKBACK_MS) => 'https://www.saferproducts.gov/RestWebServices/Recall?format=json' +
      '&RecallDateStart=' + utcDay(now - lookbackMs) + '&RecallDateEnd=' + utcDay(now),
  },
];

function remember(snapshot) {
  memory.set(snapshot.source, snapshot);
  return snapshot;
}

async function readFeed(feed, ctx) {
  const now = Date.now();
  const memo = memory.get(feed.source);
  if (memo && now < (memo.next_check_at ?? (memo.fetched_at + (memo.available ? MEMORY_TTL_MS : RETRY_MS)))) return memo;

  let l1Fallback = memo && memo.available && memo.rows.length && now - memo.fetched_at <= STALE_IF_ERROR_MS ? memo : null;
  let l2Fallback = null;
  let pendingDelete = null;

  const cache = globalThis.caches?.default;
  const key = new Request(RECALL_L2_CACHE_PREFIX + feed.source);
  if (cache) {
    try {
      const hit = await cache.match(key);
      if (hit) {
        const verified = await verifyL2Envelope(
          hit,
          MAX_FEED_BYTES,
          (stored) =>
            Boolean(
              stored && typeof stored === 'object' && !Array.isArray(stored) &&
              stored.source === feed.source &&
              Number.isFinite(stored.fetched_at) &&
              Array.isArray(stored.rows) &&
              stored.rows.every((r) => r && typeof r === 'object' && !Array.isArray(r) && Array.isArray(r.gtins)),
            ),
        );
        if (verified.ok) {
          const stored = verified.data;
          const age = now - stored.fetched_at;
          if (age < EDGE_TTL_SEC * 1000) {
            return remember({
              source: stored.source, name: stored.name || feed.name, fetched_at: stored.fetched_at,
              available: true, degraded: false, rows: stored.rows, next_check_at: now + MEMORY_TTL_MS,
            });
          }
          if (stored.rows.length && age <= STALE_IF_ERROR_MS) {
            l2Fallback = stored;
          }
        } else {
          // Deterministic Blood self-healing: evict L1 shadow + delete poisoned L2 entry, then fall through to upstream.
          memory.delete(feed.source);
          l1Fallback = null;
          pendingDelete = deletePoisonedL2(cache, key, ctx);
          if (pendingDelete && typeof ctx?.waitUntil !== 'function') await pendingDelete;
          console.error(JSON.stringify({
            ts: new Date().toISOString(),
            level: 'warn',
            event: 'recall_l2_self_healed',
            source: feed.source,
            reason: verified.reason,
          }));
        }
      }
    } catch { /* A cache miss must fall through to the source. */ }
  }

  const staleFallback = l1Fallback && l2Fallback
    ? (l1Fallback.fetched_at >= l2Fallback.fetched_at ? l1Fallback : l2Fallback)
    : (l1Fallback || l2Fallback);

  const fallbackOrEmpty = () => {
    if (staleFallback) {
      return remember({
        source: staleFallback.source,
        name: staleFallback.name || feed.name,
        fetched_at: staleFallback.fetched_at,
        available: true,
        stale: true,
        degraded: true,
        rows: staleFallback.rows,
        next_check_at: now + RETRY_MS,
      });
    }
    return remember({
      source: feed.source,
      name: feed.name,
      fetched_at: now,
      available: false,
      degraded: true,
      rows: [],
      next_check_at: now + RETRY_MS,
    });
  };

  const snapshot = {
    source: feed.source,
    name: feed.name,
    fetched_at: now,
    available: false,
    degraded: false,
    rows: [],
    next_check_at: now + MEMORY_TTL_MS,
  };
  const fetchAndParse = async (lookbackMs) => {
    const response = await fetchFeedWithRetry(feed.url(now, lookbackMs), feed.source);
    const cfMitigated = String(response?.headers?.get?.('cf-mitigated') || '').trim().toLowerCase();
    if (!response || response.status !== 200 || response.headers?.has?.('content-range') || cfMitigated === 'challenge') {
      response?.body?.cancel?.().catch?.(() => {});
      throw new Error(
        cfMitigated === 'challenge'
          ? 'Recall feed blocked by challenge'
          : response?.headers?.has?.('content-range')
            ? 'Recall feed partial response rejected'
            : `Recall feed HTTP ${response?.status ?? 'empty'}`,
      );
    }
    const rows = feed.parse(await readBoundedFeedJson(response), now, feed.limit, lookbackMs);
    return rows.filter((record) => record.gtins.length || matcher.usableBrand(record.brand)).slice(0, feed.limit);
  };
  try {
    let rows = await fetchAndParse(feed.initialLookbackMs);
    if (feed.fallbackLookbackMs && feed.limit && rows.length < feed.limit) {
      try {
        const fallbackRows = await fetchAndParse(feed.fallbackLookbackMs);
        if (fallbackRows.length >= rows.length) rows = fallbackRows;
      } catch (fallbackErr) {
        if (!rows.length) throw fallbackErr;
        console.error(JSON.stringify({
          ts: new Date().toISOString(),
          level: 'warn',
          event: 'recall_feed_fallback_error',
          source: feed.source,
          error: String(fallbackErr?.message || fallbackErr).slice(0, 140),
        }));
      }
    }
    snapshot.rows = rows;
    snapshot.available = true;
    snapshot.degraded = false;
  } catch (err) {
    const source = feed.source;
    console.error(JSON.stringify({
      ts: new Date().toISOString(),
      level: 'error',
      event: 'recall_feed_error',
      source,
      error: String(err?.message || err).slice(0, 140),
    }));
    return fallbackOrEmpty();
  }

  if (cache && snapshot.rows.length) {
    const { next_check_at: _nc, ...toCache } = snapshot;
    const save = (async () => {
      if (pendingDelete) await pendingDelete;
      const resp = await buildVerifiedL2Response(toCache, STALE_IF_ERROR_SEC);
      await cache.put(key, resp);
    })().catch(() => {});
    if (typeof ctx?.waitUntil === 'function') ctx.waitUntil(save);
    else await save;
  }
  return remember(snapshot);
}

export async function recallSnapshot(ctx) {
  const snapshots = await Promise.all(feeds.map((feed) => readFeed(feed, ctx)));
  return {
    degraded: snapshots.some((s) => Boolean(s.degraded)),
    sources: snapshots.map(({ rows, next_check_at: _nc, ...info }) => ({
      ...info, notices: rows.length, with_barcodes: rows.filter((r) => r.gtins.length).length,
    })),
    records: snapshots.flatMap(({ rows }) => rows.map((row) => ({ ...row, gtins: [...row.gtins] }))),
  };
}

export async function fetchDirectGlobalRecalls(ctx) {
  return (await recallSnapshot(ctx)).records;
}
