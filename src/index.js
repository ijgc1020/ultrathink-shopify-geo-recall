import pkg from '../package.json' with { type: 'json' };
import { readBoundedBytes } from './bounded_read.js';
import { buildVerifiedL2Response, deletePoisonedL2, verifyL2Envelope } from './l2_envelope.js';
import { recallSnapshot } from './recall_feeds.js';
/** Ultrathink GEO & Recall Shield — Production Cloudflare Worker Shopify App (0% Rev Share <$1M). */

import {
  DEFAULT_APP_HANDLE,
  buildBillingMutation,
  buildManagedPricingUrl,
  exchangeOAuthCode,
  exchangeShopifySessionToken,
  fetchActiveAppSubscriptions,
  sanitizeStoreDomain,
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

const APP_VERSION = pkg.version;
const DEFAULT_CLIENT_ID = 'c0e7a4105741812ff095e69ed281f8ab';
const DEMO_MP4_SOURCE = 'https://raw.githubusercontent.com/ijgc1020/ultrathink-shopify-geo-recall/main/docs/demo_screencast.mp4';
const PROOF_RAW_BASE = 'https://raw.githubusercontent.com/ijgc1020/ultrathink-shopify-geo-recall/main/docs/';
const SESSION_COOKIE_NAME = 'ut_shopify_sess';
const STATE_COOKIE_NAME = 'ut_oauth_state';
const SESSION_TTL_SEC = 3600;
const TOKEN_EXCHANGE_TTL_MS = 50_000;
const MAX_TOKEN_CACHE = 64;
const MAX_WEBHOOK_BYTES = 262_144;
const MAX_VIDEO_CACHE_BYTES = 2 * 1024 * 1024;
const PROXY_HEADER_TIMEOUT_MS = 12_000;
const PROXY_BODY_TIMEOUT_MS = 30_000;
const PUBLIC_SCAN_TTL_SEC = 180;
const PUBLIC_SCAN_TTL_MS = PUBLIC_SCAN_TTL_SEC * 1000;
const PUBLIC_SCAN_CACHE_MAX = 64;
const PUBLIC_SCAN_CACHE_MAX_BYTES = 2 * 1024 * 1024;
const MAX_PUBLIC_SCAN_L2_BYTES = 2 * 1024 * 1024;
const OAUTH_TS_WINDOW_SEC = 300;
const PUBLIC_ROOT_CACHE_CONTROL = 'public, max-age=300, s-maxage=3600, stale-while-revalidate=86400, stale-if-error=86400';
const CLEAR_STATE_COOKIE = `${STATE_COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;
const CLEAR_SESSION_COOKIE = `${SESSION_COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=0`;
const BASE_SEC_HEADERS = {
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  'permissions-policy': 'camera=(), microphone=(), geolocation=()',
  'x-permitted-cross-domain-policies': 'none',
};
const ALLOWED_CORS_ORIGINS = new Set([
  'https://app.eurocompliancestudio.com',
  'https://admin.shopify.com',
  'https://eurocompliancestudio.com',
]);
const ROBOTS_TXT = [
  'User-agent: *',
  'Allow: /',
  'Disallow: /app',
  'Disallow: /api/',
  'Disallow: /auth/',
  'Disallow: /webhooks/',
  'Disallow: /proof-billing.png',
  'Sitemap: https://app.eurocompliancestudio.com/sitemap.xml',
  '',
].join('\n');
const SITEMAP_XML = [
  '<?xml version="1.0" encoding="UTF-8"?>',
  '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
  '  <url>',
  '    <loc>https://app.eurocompliancestudio.com/</loc>',
  '  </url>',
  '</urlset>',
  '',
].join('\n');
const LLMS_TXT = [
  '# GEO & Recall Shield for Shopify — Ultrathink Labs',
  '',
  '> Screen Shopify product catalogs against recent FR RappelConso and US CPSC recall notices, audit AI-shopping readiness, and generate a clean storefront `llms.txt` draft.',
  '',
  '## Public Endpoints',
  '- [Standalone Scanner](https://app.eurocompliancestudio.com/): Read-only storefront scanner and local CSV recall checker.',
  '- [Catalog Scan API](https://app.eurocompliancestudio.com/api/scan?shop=example.myshopify.com): Public JSON scan of up to 25 storefront products.',
  '- [Recall Snapshot API](https://app.eurocompliancestudio.com/api/recall-snapshot): Normalized recent FR RappelConso and US CPSC recall notices.',
  '- [Health Check](https://app.eurocompliancestudio.com/health): Service status and version metadata.',
  '- [Google UCP Profile](https://app.eurocompliancestudio.com/.well-known/ucp): Machine-readable commerce capability manifest.',
  '- [Security Policy](https://app.eurocompliancestudio.com/.well-known/security.txt): RFC 9116 vulnerability disclosure details.',
  '',
  '## Plans & Policies',
  '- Free Starter: $0/month (up to 25 public products per scan).',
  '- Pro Plan: $14/month via Shopify Managed Pricing with a 7-day free trial (paginated Admin GraphQL batches of 50).',
  '- [Privacy Policy](https://eurocompliancestudio.com/privacy)',
  '- [Terms of Service](https://eurocompliancestudio.com/terms)',
  '- [EuroCompliance Studio](https://eurocompliancestudio.com/studio)',
  '',
].join('\n');
const UCP_MANIFEST = JSON.stringify({
  ucp: {
    version: '2026-08-25',
    payment_handlers: {},
    services: {
      'com.eurocompliancestudio.shopify_geo_recall': [
        {
          version: '2026-08-25',
          spec: 'https://app.eurocompliancestudio.com/llms.txt',
          transport: 'rest',
          schema: 'https://eurocompliancestudio.com/openapi.json',
          endpoint: 'https://app.eurocompliancestudio.com',
        },
      ],
    },
    capabilities: {
      'com.eurocompliancestudio.commerce.recall_screening': [
        { version: '2026-08-25', schema: 'https://eurocompliancestudio.com/schemas/ucp-audit.json' },
      ],
      'com.eurocompliancestudio.commerce.llms_txt_generation': [
        { version: '2026-08-25', schema: 'https://eurocompliancestudio.com/schemas/ucp-audit.json' },
      ],
    },
  },
  keys: [],
});
const SECURITY_TXT = [
  'Contact: mailto:security@eurocompliancestudio.com',
  'Expires: 2027-12-21T00:00:00.000Z',
  'Preferred-Languages: en, fr, de, es',
  'Canonical: https://app.eurocompliancestudio.com/.well-known/security.txt',
  'Policy: https://eurocompliancestudio.com/terms',
  '',
].join('\n');
const FAVICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="8" fill="#101615"/><path d="M16 5.5 25 9.2v6.6c0 5.4-3.8 9.6-9 10.7-5.2-1.1-9-5.3-9-10.7V9.2L16 5.5z" fill="none" stroke="#6ce2b4" stroke-width="2.2"/><path d="m12.3 16.2 2.5 2.5 5-5.2" fill="none" stroke="#ffffff" stroke-width="2.2"/></svg>`;

function renderErrorHtml(status, heading, message) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <meta name="robots" content="noindex, nofollow" />
  <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
  <title>${status} · ${heading} · GEO &amp; Recall Shield</title>
  <style>
    :root{color-scheme:dark;--bg:#101615;--panel:#171e1c;--line:#313d39;--ink:#f2f6f4;--muted:#b1bfba;--accent:#6ce2b4;--btn:#09251c}
    *{box-sizing:border-box}
    body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:var(--bg);color:var(--ink);font:400 15px/1.55 "Segoe UI",system-ui,sans-serif}
    main{max-width:480px;width:100%;background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:32px}
    .code{font:600 13px/1 "Cascadia Mono",Consolas,monospace;color:var(--accent);letter-spacing:.08em;text-transform:uppercase}
    h1{margin:10px 0 12px;font-size:26px;line-height:1.2;letter-spacing:-.02em}
    p{margin:0 0 24px;color:var(--muted)}
    a{display:inline-flex;align-items:center;min-height:44px;padding:10px 18px;border-radius:8px;background:var(--accent);color:var(--btn);font-weight:600;text-decoration:none}
    a:hover{background:#95efcd}
  </style>
</head>
<body>
  <main>
    <div class="code">HTTP ${status}</div>
    <h1>${heading}</h1>
    <p>${message}</p>
    <a href="/">Return to GEO &amp; Recall Shield</a>
  </main>
</body>
</html>`;
}

const NOT_FOUND_HTML = renderErrorHtml(
  404,
  'Page not found',
  'The requested page does not exist on app.eurocompliancestudio.com. Return to the scanner to review a Shopify storefront.',
);
const SERVER_ERROR_HTML = renderErrorHtml(
  500,
  'Something went wrong',
  'An unexpected error interrupted this request. Please try again in a moment.',
);

function wantsHtml(request, path) {
  if (path.startsWith('/api/') || path.startsWith('/webhooks/') || path.startsWith('/app/webhooks/') || path.startsWith('/.well-known/')) {
    return false;
  }
  const accept = String(request?.headers?.get('accept') || '').toLowerCase();
  return accept.includes('text/html') && !accept.startsWith('application/json');
}

function sanitizeErrorMessage(err) {
  return String(err?.message || 'Internal error')
    .replace(/[\r\n]+/g, ' ')
    .replace(/\b(?:shpat_|shpca_|shpss_|Bearer\s+|eyJ)[A-Za-z0-9._-]{4,}/gi, '[REDACTED]')
    .slice(0, 200);
}

const tokenExchangeCache = new Map();

function corsHeaders(request) {
  const origin = request?.headers?.get('origin');
  if (origin && ALLOWED_CORS_ORIGINS.has(origin)) {
    return { 'access-control-allow-origin': origin, vary: 'Origin' };
  }
  return { vary: 'Origin' };
}

function json(data, status = 200, extraHeaders = {}, request = null) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'cross-origin-opener-policy': 'same-origin',
      ...BASE_SEC_HEADERS,
      ...corsHeaders(request),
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
  return [
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline' https://cdn.shopify.com https://static.cloudflareinsights.com",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: https://cdn.shopify.com",
    "connect-src 'self' https://cdn.shopify.com https://cloudflareinsights.com",
    "font-src 'self' data:",
    `frame-ancestors ${ancestors}`,
    "base-uri 'self'",
    "object-src 'none'",
    "form-action 'self' https://admin.shopify.com",
    'upgrade-insecure-requests',
  ].join('; ') + ';';
}

function isFreshOAuthTimestamp(searchParams, nowSec = Math.floor(Date.now() / 1000)) {
  const rawTs = searchParams.get('timestamp');
  const reqTs = rawTs !== null ? Number(rawTs) : NaN;
  const ok = rawTs !== null && /^\d+$/.test(rawTs) && Number.isSafeInteger(reqTs) && Math.abs(nowSec - reqTs) <= OAUTH_TS_WINDOW_SEC;
  return { ok, reqTs };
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
      'set-cookie': `${STATE_COOKIE_NAME}=${shop}:${state}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=600`,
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

export function parseByteRange(header, total) {
  const m = /^bytes=(.+)$/i.exec(String(header || '').trim());
  if (!m) return 'invalid';
  const spec = m[1].trim();
  if (spec.includes(',')) return 'multi';
  const dash = spec.indexOf('-');
  if (dash === -1) return 'invalid';
  const startStr = spec.slice(0, dash).trim();
  const endStr = spec.slice(dash + 1).trim();
  if (!startStr && !endStr) return 'invalid';
  if (!startStr) {
    if (!/^\d+$/.test(endStr)) return 'invalid';
    const suffix = Number(endStr);
    if (!Number.isSafeInteger(suffix) || suffix <= 0 || total <= 0) return 'invalid';
    return { start: Math.max(0, total - suffix), end: total - 1 };
  }
  if (!/^\d+$/.test(startStr) || (endStr && !/^\d+$/.test(endStr))) return 'invalid';
  const start = Number(startStr);
  const end = endStr ? Math.min(Number(endStr), total - 1) : total - 1;
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start >= total || start > end) return 'invalid';
  return { start, end };
}

const BYTES_RANGE_SYNTAX_RE = /^bytes=(?:\d+-\d*|-\d+)(?:\s*,\s*(?:\d+-\d*|-\d+))*$/i;

function withBodyStreamTimeout(body, controller, timeoutMs = PROXY_BODY_TIMEOUT_MS) {
  if (!body || typeof body.getReader !== 'function') return body;
  let reader = null;
  let timer = null;
  let finished = false;
  const clear = () => {
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
  };
  const cleanup = () => {
    finished = true;
    clear();
    try { reader?.releaseLock?.(); } catch {}
    reader = null;
  };
  return new ReadableStream({
    async pull(streamCtrl) {
      if (finished) return;
      if (!reader) reader = body.getReader();
      if (timer === null) {
        timer = setTimeout(() => {
          timer = null;
          if (finished) return;
          finished = true;
          controller?.abort?.();
          const activeReader = reader;
          reader = null;
          activeReader?.cancel?.().catch?.(() => {}).finally(() => {
            try { activeReader?.releaseLock?.(); } catch {}
          });
          try { streamCtrl.error(new Error('Upstream asset stream timed out')); } catch {}
        }, timeoutMs);
      }
      try {
        while (!finished) {
          const { done, value } = await reader.read();
          if (finished) return;
          if (done) {
            cleanup();
            streamCtrl.close();
            return;
          }
          if (value?.byteLength) {
            streamCtrl.enqueue(value);
            return;
          }
        }
      } catch (err) {
        if (finished) return;
        cleanup();
        try { streamCtrl.error(err); } catch {}
      }
    },
    async cancel(reason) {
      const activeReader = reader;
      finished = true;
      clear();
      reader = null;
      if (activeReader) {
        await activeReader.cancel(reason).catch(() => {});
        try { activeReader.releaseLock?.(); } catch {}
      } else {
        await body.cancel?.(reason).catch?.(() => {});
      }
    },
  }, { highWaterMark: 0 });
}

async function proxyStaticAsset(request, ctx, cfg) {
  const range = request.headers.get('range');
  const validRangeSyntax = Boolean(range && BYTES_RANGE_SYNTAX_RE.test(range.trim()));
  const inm = request.headers.get('if-none-match');
  const edgeCache = typeof caches !== 'undefined' && caches?.default ? caches.default : null;
  const cacheKey = edgeCache ? new Request(cfg.cacheUrl, { method: 'GET' }) : null;

  const build416 = (total) => new Response(null, {
    status: 416,
    headers: {
      'content-range': `bytes */${total}`,
      'cache-control': cfg.cacheControl,
      ...BASE_SEC_HEADERS,
      ...cfg.extraHeaders,
    },
  });

  const buildCached206 = (buf, baseHeaders) => {
    const parsed = parseByteRange(range, buf.byteLength);
    if (parsed === 'invalid') return build416(buf.byteLength);
    if (parsed === 'multi') return null;
    const slice = buf.subarray(parsed.start, parsed.end + 1);
    const rHeaders = new Headers(baseHeaders);
    rHeaders.set('accept-ranges', 'bytes');
    rHeaders.set('content-range', `bytes ${parsed.start}-${parsed.end}/${buf.byteLength}`);
    rHeaders.set('content-length', String(slice.byteLength));
    return new Response(request.method === 'HEAD' ? null : slice, { status: 206, headers: rHeaders });
  };

  if (edgeCache && cacheKey) {
    try {
      const hit = await edgeCache.match(cacheKey);
      if (hit) {
        if (!range || !cfg.acceptRanges) {
          const is304 = etagMatches(inm, hit.headers.get('etag'));
          if (is304 || request.method === 'HEAD') {
            hit.body?.cancel?.().catch?.(() => {});
            return new Response(null, { status: is304 ? 304 : 200, headers: hit.headers });
          }
          return hit;
        }
        if (range.includes(',')) {
          // Multi-range: cancel cached stream before buffering into RAM and fall through to upstream
          hit.body?.cancel?.().catch?.(() => {});
        } else {
          const hitCl = Number(hit.headers.get('content-length') || 0);
          if (cfg.maxCacheBytes && Number.isFinite(hitCl) && hitCl > cfg.maxCacheBytes) {
            hit.body?.cancel?.().catch?.(() => {});
          } else {
            const buf = cfg.maxCacheBytes ? await readBoundedBytes(hit, cfg.maxCacheBytes) : new Uint8Array(await hit.arrayBuffer());
            if (buf) {
              const sliced = buildCached206(buf, hit.headers);
              if (sliced) return sliced;
            }
          }
        }
      }
    } catch {}
  }

  const fetchUpstream = async (forwardRange, keepTimer = false) => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), PROXY_HEADER_TIMEOUT_MS);
    try {
      const resp = await fetch(cfg.sourceUrl, {
        method: request.method,
        headers: forwardRange && cfg.acceptRanges && range ? { range } : {},
        signal: controller.signal,
      });
      if (!keepTimer) clearTimeout(timer);
      return { resp, controller, timer: keepTimer ? timer : null };
    } catch (err) {
      clearTimeout(timer);
      throw err;
    }
  };

  const warmColdRange = Boolean(
    edgeCache && cacheKey && cfg.acceptRanges && cfg.maxCacheBytes &&
    request.method === 'GET' && validRangeSyntax && !range.includes(','),
  );

  let upstream;
  let upstreamController = null;
  let bodyTimer = null;
  const clearBodyTimer = () => {
    if (bodyTimer) {
      clearTimeout(bodyTimer);
      bodyTimer = null;
    }
  };
  try {
    try {
      const fetched = await fetchUpstream(!warmColdRange, warmColdRange);
      upstream = fetched.resp;
      upstreamController = fetched.controller;
      bodyTimer = fetched.timer;
    } catch {
      return json({ error: cfg.errorMessage }, cfg.fallbackStatus, cfg.extraHeaders || {}, request);
    }

    if (warmColdRange && upstream.status === 200) {
      const cl = Number(upstream.headers.get('content-length') || 0);
      let buf = null;
      try {
        if (Number.isFinite(cl) && cl > cfg.maxCacheBytes) {
          upstream.body?.cancel?.().catch?.(() => {});
        } else {
          buf = await readBoundedBytes(upstream, cfg.maxCacheBytes);
        }
      } catch {
        return json({ error: cfg.errorMessage }, cfg.fallbackStatus, cfg.extraHeaders || {}, request);
      } finally {
        clearBodyTimer();
      }
      if (buf !== null) {
        const cacheHeaders = new Headers({
          'content-type': cfg.contentType,
          'cache-control': cfg.cacheControl,
          'accept-ranges': 'bytes',
          'content-length': String(buf.byteLength),
          ...BASE_SEC_HEADERS,
          ...cfg.extraHeaders,
        });
        if (cfg.contentDisposition) cacheHeaders.set('content-disposition', cfg.contentDisposition);
        const etag = upstream.headers.get('etag');
        if (etag) cacheHeaders.set('etag', etag);
        const putPromise = Promise.resolve()
          .then(() => edgeCache.put(cacheKey, new Response(buf, { status: 200, headers: cacheHeaders })))
          .catch(() => {});
        if (typeof ctx?.waitUntil === 'function') ctx.waitUntil(putPromise);
        else await putPromise;
        const sliced = buildCached206(buf, cacheHeaders);
        if (sliced) return sliced;
      }
      // Upstream exceeded maxCacheBytes: fall back to direct Range passthrough
      try {
        const fallback = await fetchUpstream(true, false);
        upstream = fallback.resp;
        upstreamController = fallback.controller;
      } catch {
        return json({ error: cfg.errorMessage }, cfg.fallbackStatus, cfg.extraHeaders || {}, request);
      }
    } else {
      clearBodyTimer();
    }

    if (upstream.status === 416) {
      upstream.body?.cancel?.().catch?.(() => {});
      const cr = upstream.headers.get('content-range');
      return new Response(null, {
        status: 416,
        headers: {
          ...(cr ? { 'content-range': cr } : {}),
          'cache-control': cfg.cacheControl,
          ...BASE_SEC_HEADERS,
          ...cfg.extraHeaders,
        },
      });
    }
    if (!upstream.ok && upstream.status !== 206) {
      upstream.body?.cancel?.().catch?.(() => {});
      return json({ error: cfg.errorMessage }, cfg.fallbackStatus, cfg.extraHeaders || {}, request);
    }

    const upstreamCt = upstream.headers.get('content-type') || '';
    const resolvedCt = upstream.status === 206 && /^multipart\/byteranges\b/i.test(upstreamCt) ? upstreamCt : cfg.contentType;
    const headers = new Headers({
      'content-type': resolvedCt,
      'cache-control': cfg.cacheControl,
      ...BASE_SEC_HEADERS,
      ...cfg.extraHeaders,
    });
    if (cfg.acceptRanges) headers.set('accept-ranges', 'bytes');
    if (cfg.contentDisposition) headers.set('content-disposition', cfg.contentDisposition);
    for (const h of ['content-length', 'content-range', 'etag']) {
      const v = upstream.headers.get(h);
      if (v) headers.set(h, v);
    }

    clearBodyTimer();
    const matched304 = !range && upstream.status === 200 && etagMatches(inm, headers.get('etag'));
    const maxCacheBytes = cfg.maxCacheBytes ?? MAX_VIDEO_CACHE_BYTES;
    const rawCl = headers.get('content-length');
    const fullCl = rawCl !== null && /^\d+$/.test(rawCl.trim()) ? Number(rawCl) : NaN;
    const fitsCache = Number.isFinite(fullCl) && fullCl > 0 && fullCl <= maxCacheBytes;
    const shouldCache = Boolean(edgeCache && cacheKey && request.method === 'GET' && !range && upstream.status === 200 && fitsCache);
    if (request.method === 'HEAD' || (matched304 && !shouldCache)) {
      upstream.body?.cancel?.().catch?.(() => {});
      return new Response(null, { status: matched304 ? 304 : upstream.status, headers });
    }
    const guardedBody = withBodyStreamTimeout(upstream.body, upstreamController, cfg.bodyTimeoutMs ?? PROXY_BODY_TIMEOUT_MS);
    const fullResp = new Response(guardedBody, { status: upstream.status, headers });
    if (shouldCache) {
      const putPromise = Promise.resolve().then(() => edgeCache.put(cacheKey, matched304 ? fullResp : fullResp.clone())).catch(() => {});
      if (typeof ctx?.waitUntil === 'function') ctx.waitUntil(putPromise);
      else await putPromise;
    }
    return matched304 ? new Response(null, { status: 304, headers }) : fullResp;
  } finally {
    clearBodyTimer();
  }
}

async function exchangeTokenCached(verified, jwt, apiKey, secret) {
  const now = Date.now();
  const cacheKey = verified.sub ? `${apiKey}|${verified.shop}|${verified.sub}` : `${apiKey}|${verified.shop}|${await sha256Hex(jwt)}`;
  const existing = tokenExchangeCache.get(cacheKey);
  if (existing && existing.expMs > now) {
    tokenExchangeCache.delete(cacheKey);
    tokenExchangeCache.set(cacheKey, existing);
    return { accessToken: existing.token, tokenCacheKey: cacheKey };
  }
  if (existing) tokenExchangeCache.delete(cacheKey);

  const token = await exchangeShopifySessionToken(verified.shop, jwt, apiKey, secret);
  const storedAt = Date.now();
  if (tokenExchangeCache.size >= MAX_TOKEN_CACHE) {
    for (const [k, v] of tokenExchangeCache) {
      if (v.expMs <= storedAt) tokenExchangeCache.delete(k);
    }
    if (tokenExchangeCache.size >= MAX_TOKEN_CACHE) {
      tokenExchangeCache.delete(tokenExchangeCache.keys().next().value);
    }
  }
  tokenExchangeCache.set(cacheKey, { expMs: storedAt + TOKEN_EXCHANGE_TTL_MS, token });
  return { accessToken: token, tokenCacheKey: cacheKey };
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
      const { accessToken, tokenCacheKey } = await exchangeTokenCached(verified, jwt, apiKey, secret);
      return { shop: verified.shop, accessToken, tokenCacheKey, authMode: 'app_bridge_token_exchange' };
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

const PUBLIC_SCAN_CACHE = new Map();
let publicScanCacheBytes = 0;

function isCacheablePublicScan(res) {
  if (!res || typeof res !== 'object') return false;
  if (res.authenticated_admin || res.error) return false;
  if (res.catalog_status === 'unavailable' || res.catalog_status === 'empty') return false;
  if (!(res.products_scanned > 0)) return false;
  if (res.readiness?.partial) return false;
  if (!Array.isArray(res.recall_sources) || res.recall_sources.length === 0) return false;
  if (res.recall_sources.some((s) => !s || s.available !== true || s.degraded === true || s.stale === true)) return false;
  return true;
}

function deletePublicScanL1(domain) {
  const existing = PUBLIC_SCAN_CACHE.get(domain);
  if (!existing) return;
  PUBLIC_SCAN_CACHE.delete(domain);
  publicScanCacheBytes = Math.max(0, publicScanCacheBytes - existing.bytes);
}

function getPublicScanL1(domain, now) {
  const entry = PUBLIC_SCAN_CACHE.get(domain);
  if (!entry) return null;
  if (entry.expMs <= now) {
    deletePublicScanL1(domain);
    return null;
  }
  PUBLIC_SCAN_CACHE.delete(domain);
  PUBLIC_SCAN_CACHE.set(domain, entry);
  return entry.data;
}

function setPublicScanL1(domain, data, now, expMs = now + PUBLIC_SCAN_TTL_MS) {
  if (expMs <= now) return;
  const bytes = HTML_ENC.encode(JSON.stringify(data)).byteLength;
  deletePublicScanL1(domain);
  if (bytes > PUBLIC_SCAN_CACHE_MAX_BYTES) return;
  if (PUBLIC_SCAN_CACHE.size >= PUBLIC_SCAN_CACHE_MAX || publicScanCacheBytes + bytes > PUBLIC_SCAN_CACHE_MAX_BYTES) {
    for (const [k, v] of PUBLIC_SCAN_CACHE) if (v.expMs <= now) deletePublicScanL1(k);
    while (
      PUBLIC_SCAN_CACHE.size > 0 &&
      (PUBLIC_SCAN_CACHE.size >= PUBLIC_SCAN_CACHE_MAX || publicScanCacheBytes + bytes > PUBLIC_SCAN_CACHE_MAX_BYTES)
    ) {
      deletePublicScanL1(PUBLIC_SCAN_CACHE.keys().next().value);
    }
  }
  PUBLIC_SCAN_CACHE.set(domain, { data, expMs, bytes });
  publicScanCacheBytes += bytes;
}

const APP_HTML_MEMO = new Map();
const PUBLIC_ROOT_HTML_MEMO = new Map();
const HTML_ENC = new TextEncoder();
let _renderAppHtml = null;

async function getRenderAppHtml() {
  if (!_renderAppHtml) {
    ({ renderAppHtml: _renderAppHtml } = await import('./app_view.js'));
  }
  return _renderAppHtml;
}

async function renderAppHtmlEntry(clientId, defaultShop = '', managedPricingUrl = buildManagedPricingUrl(defaultShop), appHandle = DEFAULT_APP_HANDLE, includeAppBridge = true, noindex = false) {
  const key = `${clientId}|${defaultShop}|${managedPricingUrl}|${appHandle}|${includeAppBridge ? '1' : '0'}|${noindex ? '1' : '0'}`;
  const isDefaultRoot = defaultShop === '' && !includeAppBridge && !noindex;
  if (isDefaultRoot) {
    const rootHit = PUBLIC_ROOT_HTML_MEMO.get(key);
    if (rootHit) return rootHit;
    const renderAppHtml = await getRenderAppHtml();
    const html = renderAppHtml(clientId, defaultShop, managedPricingUrl, appHandle, includeAppBridge, noindex);
    const bytes = HTML_ENC.encode(html);
    const etag = `W/"${(await sha256Hex(bytes)).slice(0, 16)}"`;
    const entry = { bytes, etag };
    if (PUBLIC_ROOT_HTML_MEMO.size >= 8) PUBLIC_ROOT_HTML_MEMO.delete(PUBLIC_ROOT_HTML_MEMO.keys().next().value);
    PUBLIC_ROOT_HTML_MEMO.set(key, entry);
    return entry;
  }
  const cacheableShop = defaultShop === '' || isValidShopDomain(defaultShop);
  let entry = cacheableShop ? APP_HTML_MEMO.get(key) : null;
  if (entry) {
    APP_HTML_MEMO.delete(key);
    APP_HTML_MEMO.set(key, entry);
    return entry;
  }
  const renderAppHtml = await getRenderAppHtml();
  const html = renderAppHtml(clientId, defaultShop, managedPricingUrl, appHandle, includeAppBridge, noindex);
  const bytes = HTML_ENC.encode(html);
  const etag = `W/"${(await sha256Hex(bytes)).slice(0, 16)}"`;
  entry = { bytes, etag };
  if (cacheableShop) {
    if (APP_HTML_MEMO.size >= 64) APP_HTML_MEMO.delete(APP_HTML_MEMO.keys().next().value);
    APP_HTML_MEMO.set(key, entry);
  }
  return entry;
}

async function handleRequest(request, env, ctx) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, '') || '/';
  const clientId = String(env?.SHOPIFY_API_KEY || DEFAULT_CLIENT_ID).trim();
  const apiVersion = env?.SHOPIFY_API_VERSION || '2026-10';
  const appHandle = env?.SHOPIFY_APP_HANDLE || DEFAULT_APP_HANDLE;

  const respond = (data, status = 200, extraHeaders = {}) => json(data, status, extraHeaders, request);

  if (request.method === 'OPTIONS') {
    return new Response(null, {
      status: 204,
      headers: {
        ...BASE_SEC_HEADERS,
        ...corsHeaders(request),
        'access-control-allow-methods': 'GET, POST, OPTIONS',
        'access-control-allow-headers': 'Authorization, Content-Type',
        'access-control-max-age': '86400',
      },
    });
  }

  const methodNotAllowed = (allow) => respond({ error: 'Method Not Allowed' }, 405, { allow });

  if (path === '/robots.txt') {
    if (request.method !== 'GET' && request.method !== 'HEAD') return methodNotAllowed('GET, HEAD');
    return new Response(request.method === 'HEAD' ? null : ROBOTS_TXT, {
      headers: {
        'content-type': 'text/plain; charset=utf-8',
        'cache-control': 'public, max-age=3600',
        'cross-origin-opener-policy': 'same-origin',
        ...BASE_SEC_HEADERS,
      },
    });
  }
  if (path === '/sitemap.xml') {
    if (request.method !== 'GET' && request.method !== 'HEAD') return methodNotAllowed('GET, HEAD');
    return new Response(request.method === 'HEAD' ? null : SITEMAP_XML, {
      headers: {
        'content-type': 'application/xml; charset=utf-8',
        'cache-control': 'public, max-age=3600',
        'cross-origin-opener-policy': 'same-origin',
        ...BASE_SEC_HEADERS,
      },
    });
  }
  if (path === '/llms.txt') {
    if (request.method !== 'GET' && request.method !== 'HEAD') return methodNotAllowed('GET, HEAD');
    return new Response(request.method === 'HEAD' ? null : LLMS_TXT, {
      headers: {
        'content-type': 'text/markdown; charset=utf-8',
        'cache-control': 'public, max-age=3600, stale-while-revalidate=86400',
        'cross-origin-opener-policy': 'same-origin',
        ...BASE_SEC_HEADERS,
      },
    });
  }
  if (path === '/.well-known/ucp') {
    if (request.method !== 'GET' && request.method !== 'HEAD') return methodNotAllowed('GET, HEAD');
    return new Response(request.method === 'HEAD' ? null : UCP_MANIFEST, {
      headers: {
        'content-type': 'application/json; charset=utf-8',
        'cache-control': 'public, max-age=3600, stale-while-revalidate=86400',
        'cross-origin-opener-policy': 'same-origin',
        ...BASE_SEC_HEADERS,
        ...corsHeaders(request),
      },
    });
  }
  if (path === '/.well-known/security.txt') {
    if (request.method !== 'GET' && request.method !== 'HEAD') return methodNotAllowed('GET, HEAD');
    return new Response(request.method === 'HEAD' ? null : SECURITY_TXT, {
      headers: {
        'content-type': 'text/plain; charset=utf-8',
        'cache-control': 'public, max-age=86400',
        'cross-origin-opener-policy': 'same-origin',
        ...BASE_SEC_HEADERS,
      },
    });
  }
  if (path === '/favicon.svg') {
    if (request.method !== 'GET' && request.method !== 'HEAD') return methodNotAllowed('GET, HEAD');
    return new Response(request.method === 'HEAD' ? null : FAVICON_SVG, {
      headers: {
        'content-type': 'image/svg+xml; charset=utf-8',
        'cache-control': 'public, max-age=86400, stale-while-revalidate=604800',
        'cross-origin-opener-policy': 'same-origin',
        ...BASE_SEC_HEADERS,
      },
    });
  }
  if (path === '/favicon.ico') {
    if (request.method !== 'GET' && request.method !== 'HEAD') return methodNotAllowed('GET, HEAD');
    return new Response(null, {
      status: 301,
      headers: {
        location: '/favicon.svg',
        'cache-control': 'public, max-age=86400',
        ...BASE_SEC_HEADERS,
      },
    });
  }
  if (path === '/health') {
    if (request.method !== 'GET' && request.method !== 'HEAD') return methodNotAllowed('GET, HEAD');
    if (request.method === 'HEAD') {
      return new Response(null, {
        status: 200,
        headers: {
          'content-type': 'application/json; charset=utf-8',
          'cache-control': 'no-store',
          'cross-origin-opener-policy': 'same-origin',
          ...BASE_SEC_HEADERS,
          ...corsHeaders(request),
        },
      });
    }
    return respond({
      status: 'ok',
      app: 'ultrathink-shopify-geo-recall',
      version: APP_VERSION,
      domain: 'app.eurocompliancestudio.com',
      secret_configured: Boolean(String(env?.SHOPIFY_API_SECRET || '').trim()),
      billing_usd: env?.PRO_PRICE_USD || '14.00',
      rev_share_under_1m: '0%',
    });
  }
    if (path === '/demo.mp4' || path === '/walkthrough-1.7.mp4') {
      if (request.method !== 'GET' && request.method !== 'HEAD') return methodNotAllowed('GET, HEAD');
      const walkthrough = path === '/walkthrough-1.7.mp4';
      return proxyStaticAsset(request, ctx, {
        cacheUrl: url.origin + path,
        sourceUrl: walkthrough ? PROOF_RAW_BASE + 'walkthrough-1.7.mp4' : DEMO_MP4_SOURCE,
        contentType: 'video/mp4',
        cacheControl: 'public, max-age=86400, stale-while-revalidate=86400',
        acceptRanges: true,
        maxCacheBytes: MAX_VIDEO_CACHE_BYTES,
        contentDisposition: walkthrough ? 'inline; filename="GEO-Recall-Shield-1.7.0.mp4"' : 'inline; filename="ultrathink-shopify-demo.mp4"',
        fallbackStatus: 502,
        errorMessage: 'Demo video unavailable',
      });
    }
    if (path === '/proof-billing.png') {
      if (request.method !== 'GET' && request.method !== 'HEAD') return methodNotAllowed('GET, HEAD');
      return proxyStaticAsset(request, ctx, {
        cacheUrl: `${url.origin}/proof-billing.png`,
        sourceUrl: `${PROOF_RAW_BASE}billing_fix_proof.png`,
        contentType: 'image/png',
        cacheControl: 'public, max-age=3600, stale-while-revalidate=86400',
        acceptRanges: false,
        maxCacheBytes: MAX_VIDEO_CACHE_BYTES,
        contentDisposition: '',
        fallbackStatus: 404,
        errorMessage: 'Proof image unavailable',
        extraHeaders: { 'x-robots-tag': 'noindex' },
      });
    }
    if (path === '/' || path === '/app' || (path.startsWith('/app/') && !path.startsWith('/app/webhooks/'))) {
      if (request.method !== 'GET' && request.method !== 'HEAD') return methodNotAllowed('GET, HEAD');
      const shopParam = normalizeShopParam(url.searchParams.get('shop'));
      const hasEmbedded = url.searchParams.get('embedded') === '1' || url.searchParams.has('id_token');
      // Shopify Automated Check: top-level install with valid shop + cryptographically verified fresh hmac (non-embedded, no valid fresh session for this shop) immediately starts OAuth
      if (isValidShopDomain(shopParam) && url.searchParams.has('hmac') && !hasEmbedded) {
        const secret = String(env?.SHOPIFY_API_SECRET || '').trim();
        const { ok: validTs, reqTs } = isFreshOAuthTimestamp(url.searchParams);
        const validHmac = Boolean(secret && validTs) && (await verifyOAuthHmac(url.searchParams, secret));
        if (validHmac) {
          const sealedCookie = readCookie(request.headers.get('cookie') || '', SESSION_COOKIE_NAME);
          const opened = sealedCookie ? await openTokenCookie(sealedCookie, secret) : null;
          const freshSession = opened?.shop === shopParam && Number.isFinite(opened?.iat) && reqTs <= opened.iat + 5;
          if (!freshSession) return startOAuthRedirect(url.origin, shopParam, clientId);
        }
      }
      const safeDefault = shopParam.length <= 253 && /^[a-z0-9.-]+$/i.test(shopParam) ? shopParam : '';
      const managedPricingUrl = buildManagedPricingUrl(shopParam, appHandle);
      const includeAppBridge = path !== '/' || Boolean(shopParam || hasEmbedded || url.searchParams.has('host'));
      const noindex = path !== '/' || url.searchParams.has('shop') || url.searchParams.has('host') || url.searchParams.has('embedded') || url.searchParams.has('id_token');
      const hasAuthHeader = Boolean(request.headers.get('authorization'));
      const hasSessionCookie = Boolean(readCookie(request.headers.get('cookie') || '', SESSION_COOKIE_NAME));
      const hasShopifyQuery = Boolean(
        shopParam || hasEmbedded || url.searchParams.has('shop') || url.searchParams.has('host') ||
        url.searchParams.has('hmac') || url.searchParams.has('code') || url.searchParams.has('session'),
      );
      const isPublicRoot = path === '/' && (request.method === 'GET' || request.method === 'HEAD') && !hasShopifyQuery && !hasAuthHeader && !hasSessionCookie;
      const { bytes, etag } = await renderAppHtmlEntry(clientId, safeDefault, managedPricingUrl, appHandle, includeAppBridge, noindex);
      const htmlHeaders = {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': isPublicRoot ? PUBLIC_ROOT_CACHE_CONTROL : 'private, no-store',
        'content-security-policy': buildEmbeddedCsp(shopParam),
        ...(isPublicRoot ? { etag, vary: 'Cookie, Authorization' } : {}),
        ...(includeAppBridge ? { link: '<https://cdn.shopify.com>; rel=preconnect' } : {}),
        ...(noindex ? { 'x-robots-tag': 'noindex, nofollow' } : {}),
        ...BASE_SEC_HEADERS,
      };
      if (isPublicRoot && etagMatches(request.headers.get('if-none-match'), etag)) {
        return new Response(null, { status: 304, headers: htmlHeaders });
      }
      return new Response(request.method === 'HEAD' ? null : bytes, { headers: htmlHeaders });
    }
    if (path === '/api/session-check') {
      if (request.method !== 'GET') return methodNotAllowed('GET');
      const auth = request.headers.get('authorization') || '';
      if (!auth.toLowerCase().startsWith('bearer ')) return respond({ error: 'Missing Bearer session token', reason: 'missing_bearer' }, 401);
      const res = await verifySessionTokenJwtDetailed(auth.slice(7).trim(), clientId, env?.SHOPIFY_API_SECRET || '');
      if (!res.ok) return respond({ error: 'Invalid session token', reason: res.reason }, 401);
      return respond({ ok: true, shop: res.shop, auth: 'app_bridge_jwt', managed_pricing_url: buildManagedPricingUrl(res.shop, appHandle) }, 200);
    }
    if (path === '/api/billing/status') {
      if (request.method !== 'GET') return methodNotAllowed('GET');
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
          return respond({ ...base, authenticated: true, shop: session.shop, ...(await fetchActiveAppSubscriptions(session.shop, session.accessToken, apiVersion)) });
        } catch (err) {
          if (err?.status === 401 && session.tokenCacheKey) tokenExchangeCache.delete(session.tokenCacheKey);
          const revoked = session.authMode === 'oauth_cookie' && err?.status === 401;
          return respond({ ...base, authenticated: err?.status !== 401, shop: session.shop, warning: err.message }, 200, revoked ? { 'set-cookie': CLEAR_SESSION_COOKIE } : {});
        }
      }
      return respond(base);
    }
    if (path === '/api/recall-snapshot') {
      if (request.method !== 'GET') return methodNotAllowed('GET');
      const snapshot = await recallSnapshot(ctx);
      return snapshot.records.length ? respond(snapshot) : respond({
        code: 'RECALL_SOURCES_UNAVAILABLE', error: 'No usable recall notices are available. Try again later.',
      }, 503);
    }
    if (path === '/api/scan') {
      if (request.method !== 'GET') return methodNotAllowed('GET');
      let session = null;
      try {
        session = await resolveAdminSession(request, env);
        if (session?.error) return respond({ error: session.error }, 401);
        if (url.searchParams.get('scope') === 'admin' && !session?.accessToken) {
          return respond({ error: 'The Admin session ended. Reopen this app in Shopify.' }, 401);
        }
        const shopTarget = session?.shop || url.searchParams.get('shop') || '';
        const after = url.searchParams.get('after') || null;
        if (after) {
          if (!session?.accessToken) return respond({ error: 'Open Shopify Admin to load another page.' }, 401);
          if (after.length > 2048) return respond({ error: 'Invalid catalog page.' }, 400);
          let planUnauthorized = false;
          let planRevoked = false;
          const plan = await fetchActiveAppSubscriptions(session.shop, session.accessToken, apiVersion).catch((err) => {
            if (err?.status === 401) {
              planUnauthorized = true;
              if (session.tokenCacheKey) tokenExchangeCache.delete(session.tokenCacheKey);
              if (session.authMode === 'oauth_cookie') planRevoked = true;
            }
            return null;
          });
          if (!plan) {
            return planUnauthorized
              ? respond({ error: 'The Admin session ended. Reopen this app in Shopify.' }, 401, planRevoked ? { 'set-cookie': CLEAR_SESSION_COOKIE } : {})
              : respond({ error: 'Could not verify your plan. Try again in Shopify.' }, 503);
          }
          if (!plan.is_pro) {
            return respond({
              error: 'Additional catalog pages require an active Pro plan.',
              code: 'PRO_PLAN_REQUIRED',
              upgrade_url: buildManagedPricingUrl(session.shop, appHandle),
            }, 402);
          }
          const res = await scanShopifyStore(shopTarget, { accessToken: session.accessToken, apiVersion, after }, ctx);
          return respond(res, res.catalog_status === 'unavailable' ? 503 : 200, { 'x-ultrathink-cache': 'MISS' });
        }
        const isPublicScan = !session?.accessToken && url.searchParams.get('scope') !== 'admin';
        if (isPublicScan) {
          const canonicalDomain = sanitizeStoreDomain(shopTarget);
          const now = Date.now();
          const l1Hit = getPublicScanL1(canonicalDomain, now);
          if (l1Hit) return respond(l1Hit, 200, { 'x-ultrathink-cache': 'HIT' });

          const edgeCache = typeof caches !== 'undefined' && caches?.default ? caches.default : null;
          const scanCacheKey = edgeCache
            ? new Request('https://app.eurocompliancestudio.com/__edge_cache/public-scan-v1/' + encodeURIComponent(canonicalDomain))
            : null;
          let pendingScanDelete = null;
          if (edgeCache && scanCacheKey) {
            try {
              const l2Hit = await edgeCache.match(scanCacheKey);
              if (l2Hit) {
                const verified = await verifyL2Envelope(
                  l2Hit,
                  MAX_PUBLIC_SCAN_L2_BYTES,
                  (stored) =>
                    Boolean(
                      stored && typeof stored === 'object' && !Array.isArray(stored) &&
                      stored.data?.store_domain === canonicalDomain &&
                      Number.isFinite(stored.cached_at) &&
                      isCacheablePublicScan(stored.data),
                    ),
                );
                if (verified.ok) {
                  const stored = verified.data;
                  if (now - stored.cached_at < PUBLIC_SCAN_TTL_MS) {
                    const remainingExpMs = Math.min(now + PUBLIC_SCAN_TTL_MS, stored.cached_at + PUBLIC_SCAN_TTL_MS);
                    setPublicScanL1(canonicalDomain, stored.data, now, remainingExpMs);
                    return respond(stored.data, 200, { 'x-ultrathink-cache': 'HIT' });
                  }
                } else {
                  deletePublicScanL1(canonicalDomain);
                  pendingScanDelete = deletePoisonedL2(edgeCache, scanCacheKey, ctx);
                  if (pendingScanDelete && typeof ctx?.waitUntil !== 'function') await pendingScanDelete;
                  console.error(JSON.stringify({
                    ts: new Date().toISOString(),
                    level: 'warn',
                    event: 'public_scan_l2_self_healed',
                    domain: canonicalDomain,
                    reason: verified.reason,
                  }));
                }
              }
            } catch { /* A cache miss falls through to a live public scan. */ }
          }

          const res = await scanShopifyStore(canonicalDomain, { apiVersion }, ctx);
          const status = res.catalog_status === 'unavailable' ? 503 : 200;
          if (status === 200 && isCacheablePublicScan(res)) {
            const storedAt = Date.now();
            setPublicScanL1(canonicalDomain, res, storedAt);
            if (edgeCache && scanCacheKey) {
              const save = (async () => {
                if (pendingScanDelete) await pendingScanDelete;
                const resp = await buildVerifiedL2Response({ cached_at: storedAt, data: res }, PUBLIC_SCAN_TTL_SEC);
                await edgeCache.put(scanCacheKey, resp);
              })().catch(() => {});
              if (typeof ctx?.waitUntil === 'function') ctx.waitUntil(save);
              else await save;
            }
          }
          return respond(res, status, { 'x-ultrathink-cache': 'MISS' });
        }
        const res = await scanShopifyStore(shopTarget, { accessToken: session?.accessToken, apiVersion, after }, ctx);
        return respond(res, res.catalog_status === 'unavailable' ? 503 : 200, { 'x-ultrathink-cache': 'MISS' });
      } catch (err) {
        if (err?.status === 401 && session?.tokenCacheKey) tokenExchangeCache.delete(session.tokenCacheKey);
        const revoked = session?.authMode === 'oauth_cookie' && err?.status === 401;
        const extra = revoked ? { 'set-cookie': CLEAR_SESSION_COOKIE } : {};
        if (err.code === 'ADMIN_CATALOG_UNAVAILABLE') {
          return respond({ error: err.message, code: err.code, catalog_status: 'unavailable', screening_performed: false }, 503, extra);
        }
        return respond({ error: err.message }, 400, extra);
      }
    }
    if (path === '/api/billing-preview') {
      if (request.method !== 'GET') return methodNotAllowed('GET');
      return respond(buildBillingMutation(`${url.origin}/app`, env?.PRO_PRICE_USD || '14.00', env?.TRIAL_DAYS || 7), 200);
    }
    if (path === '/api/billing/subscribe') {
      if (request.method !== 'POST') return methodNotAllowed('POST');
      const secret = String(env?.SHOPIFY_API_SECRET || '').trim();
      const auth = request.headers.get('authorization') || '';
      let shop = '';
      if (auth.toLowerCase().startsWith('bearer ')) {
        const verified = await verifySessionTokenJwt(auth.slice(7).trim(), clientId, secret);
        if (verified?.shop) shop = verified.shop;
      } else {
        const reqOrigin = request.headers.get('origin');
        const fetchSite = (request.headers.get('sec-fetch-site') || '').trim().toLowerCase();
        if (
          (reqOrigin && !ALLOWED_CORS_ORIGINS.has(reqOrigin)) ||
          (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none')
        ) {
          return respond({ error: 'Cross-origin cookie request rejected' }, 403);
        }
        const sealed = readCookie(request.headers.get('cookie') || '', SESSION_COOKIE_NAME);
        const opened = sealed && secret ? await openTokenCookie(sealed, secret) : null;
        if (opened?.shop) shop = opened.shop;
      }
      if (!shop) return respond({ error: 'Shopify Admin authentication required for billing' }, 401);
      const managedPricingUrl = buildManagedPricingUrl(shop, appHandle);
      return respond({
        ok: true,
        billing_mode: 'shopify_managed_pricing',
        shop,
        app_handle: appHandle,
        confirmationUrl: managedPricingUrl,
        managed_pricing_url: managedPricingUrl,
      }, 200);
    }
    if (path === '/auth') {
      if (request.method !== 'GET') return methodNotAllowed('GET');
      const shop = normalizeShopParam(url.searchParams.get('shop'));
      if (!isValidShopDomain(shop)) return respond({ error: 'Invalid .myshopify.com shop domain' }, 400);
      if (!clientId) return respond({ error: 'SHOPIFY_API_KEY not configured' }, 503);
      return startOAuthRedirect(url.origin, shop, clientId);
    }
    if (path === '/auth/callback') {
      if (request.method !== 'GET') return methodNotAllowed('GET');
      const shop = normalizeShopParam(url.searchParams.get('shop'));
      if (!isValidShopDomain(shop)) return respond({ error: 'Invalid shop domain' }, 400);
      const secret = String(env?.SHOPIFY_API_SECRET || '').trim();
      const testMode = env?.SHOPIFY_TEST_MODE === '1';
      const ok = await verifyOAuthHmac(url.searchParams, secret);
      if (!ok) return respond({ error: 'Invalid Shopify OAuth HMAC signature' }, 401);
      if (!testMode && !isFreshOAuthTimestamp(url.searchParams).ok) {
        return respond({ error: 'Expired or invalid Shopify OAuth timestamp' }, 401, { 'set-cookie': CLEAR_STATE_COOKIE });
      }
      const reqState = url.searchParams.get('state') || '';
      const cookieState = readCookie(request.headers.get('cookie') || '', STATE_COOKIE_NAME);
      const code = url.searchParams.get('code') || '';
      if (!testMode && !code) {
        return respond({ error: 'Missing Shopify OAuth authorization code' }, 400, { 'set-cookie': CLEAR_STATE_COOKIE });
      }
      const isRealExchange = Boolean(code) && !testMode;
      const expectedCookieState = reqState ? `${shop}:${reqState}` : '';
      const statesMatch = Boolean(cookieState && expectedCookieState) && (await timingSafeEqualStrings(cookieState, expectedCookieState));
      if (isRealExchange ? !statesMatch : Boolean(cookieState || reqState) && !statesMatch) {
        return respond({ error: 'OAuth state mismatch' }, 403, { 'set-cookie': CLEAR_STATE_COOKIE });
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
          return respond({ error: err.message }, 502, { 'set-cookie': CLEAR_STATE_COOKIE });
        }
      }
      return respond(
        { status: 'oauth_hmac_verified', shop, next: `${url.origin}/app?shop=${encodeURIComponent(shop)}` },
        200,
        { 'set-cookie': CLEAR_STATE_COOKIE },
      );
    }
    if (path === '/webhooks/compliance' || path.startsWith('/webhooks/') || path.startsWith('/app/webhooks/')) {
      if (request.method !== 'POST') return respond({ error: 'Method Not Allowed' }, 405, { allow: 'POST' });
      const cl = Number(request.headers.get('content-length') || 0);
      if (Number.isFinite(cl) && cl > MAX_WEBHOOK_BYTES) {
        request.body?.cancel?.().catch?.(() => {});
        return respond({ error: 'Payload Too Large' }, 413);
      }
      const rawBytes = await readBoundedBytes(request, MAX_WEBHOOK_BYTES);
      if (!rawBytes) return respond({ error: 'Payload Too Large' }, 413);
      const hmac = request.headers.get('x-shopify-hmac-sha256') || '';
      if (!(await verifyWebhookHmac(rawBytes, hmac, String(env?.SHOPIFY_API_SECRET || '').trim()))) {
        return respond({ error: 'Invalid webhook HMAC signature' }, 401);
      }
      return respond({ ok: true, topic: request.headers.get('x-shopify-topic') || 'compliance', pii_stored: false }, 200);
    }
    if (wantsHtml(request, path)) {
      return new Response(request.method === 'HEAD' ? null : NOT_FOUND_HTML, {
        status: 404,
        headers: {
          'content-type': 'text/html; charset=utf-8',
          'cache-control': 'no-store',
          'x-robots-tag': 'noindex, nofollow',
          'content-security-policy': buildEmbeddedCsp(''),
          ...BASE_SEC_HEADERS,
        },
      });
    }
    return respond({ error: 'Not found' }, 404);
}

export default {
  async fetch(request, env, ctx) {
    try {
      return await handleRequest(request, env, ctx);
    } catch (err) {
      let safePath = '/';
      try { safePath = new URL(request?.url || 'https://app.eurocompliancestudio.com/').pathname; } catch {}
      console.error(JSON.stringify({
        ts: new Date().toISOString(),
        level: 'error',
        event: 'unhandled_worker_error',
        app: 'ultrathink-shopify-geo-recall',
        version: APP_VERSION,
        method: String(request?.method || 'GET').slice(0, 16),
        path: safePath.slice(0, 200),
        error_name: String(err?.name || 'Error').slice(0, 64),
        message: sanitizeErrorMessage(err),
      }));
      if (wantsHtml(request, safePath)) {
        return new Response(request?.method === 'HEAD' ? null : SERVER_ERROR_HTML, {
          status: 500,
          headers: {
            'content-type': 'text/html; charset=utf-8',
            'cache-control': 'no-store',
            'x-robots-tag': 'noindex, nofollow',
            'content-security-policy': buildEmbeddedCsp(''),
            ...BASE_SEC_HEADERS,
          },
        });
      }
      return json({ error: 'Internal server error', code: 'INTERNAL_ERROR' }, 500, {}, request);
    }
  },
};
