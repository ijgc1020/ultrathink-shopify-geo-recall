/** Offline fixtures for catalog quality, coverage, exports and page entitlements. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import pkg from './package.json' with { type: 'json' };
import worker from './src/index.js';
import {
  buildScanReport, fetchActiveAppSubscriptions, generateStoreLlmsTxt, matchCatalogRecalls, scanShopifyStore, sanitizeStoreDomain,
} from './src/recall_geo.js';
import { sealTokenCookie, timingSafeEqualBytes, timingSafeEqualStrings } from './src/shopify_crypto.js';
import crypto from 'node:crypto';

const domain = 'catalog.example';
const shop = 'fixture.myshopify.com';
const product = {
  id: 1, handle: 'blue-bottle', title: 'Blue bottle', vendor: 'Sample shop',
  variants: [{ barcode: '0123456789012', price: '11.99' }],
};
const feed = { source: 'FR_RAPPELCONSO', reference: 'example', gtin: '0123456789012' };
const recent = {
  numero_fiche: 'Example', libelle: 'Bottle', marque_produit: 'No brand',
  identification_produits: ['3569870123456$lot 1$2026-12-01', '0123456789012$9876543210123$no date', '$01234567$'],
};
const mockResponse = (body) => Response.json(body);
const unavailable = () => new Response(null, { status: 503 });

function report(overrides) {
  return buildScanReport({
    domain, products: [product], catalogSource: 'products_json', records: [feed], sources: [],
    llms: 'found', ucp: 'found', ...overrides,
  });
}

test('RappelConso reads every first field, never the lot or date, and tracks each source separately', async (t) => {
  const { recallSnapshot } = await import('./src/recall_feeds.js?fr-normalization');
  const requests = [];
  t.mock.method(globalThis, 'fetch', async (url) => {
    requests.push(url);
    return url.includes('economie.gouv.fr') ? mockResponse({ results: [recent] }) : unavailable();
  });
  const snapshot = await recallSnapshot();
  assert.deepEqual(snapshot.records[0].gtins, ['3569870123456','0123456789012']);
  assert.equal(snapshot.sources[0].available, true);
  assert.equal(snapshot.sources[1].available, false);
  assert.equal(snapshot.sources[1].notices, 0);
  assert.equal(matchCatalogRecalls([product],snapshot.records)[0].match_kind, 'barcode');
  const afterFirst = requests.length;
  assert.equal(afterFirst, 3);
  snapshot.records[0].gtins.splice(0);
  assert.equal((await recallSnapshot()).records[0].gtins.length, 2);
  assert.equal(requests.length, afterFirst);
});

test('US product UPC fields and manufacturer-only notices are distinct', async (t) => {
  const { recallSnapshot } = await import('./src/recall_feeds.js?us-normalization');
  const RecallDate = new Date().toISOString();
  t.mock.method(globalThis, 'fetch', async (url) => url.includes('economie.gouv.fr') ?
    mockResponse({ results: [] }) : mockResponse([
      { RecallDate, Products: [{ UPC: '0123456789012' }], RecallNumber: 77 },
      { RecallDate, Manufacturers: [{ Name: 'Sample Shop' }] },
      { RecallDate, Products: [{ UPC: null }], Manufacturers: [{ Name: 'unknown' }] },
    ]));
  const { records, sources } = await recallSnapshot();
  assert.equal(sources[1].notices, 2);
  assert.equal(sources[1].with_barcodes, 1);
  assert.deepEqual(matchCatalogRecalls([product], records).map((m) => m.match_kind), ['barcode','brand']);
});

test('malformed source payloads fail independently without green status', async (t) => {
  const { recallSnapshot } = await import('./src/recall_feeds.js?malformed');
  t.mock.method(globalThis, 'fetch', async (url) => url.includes('economie.gouv.fr') ?
    mockResponse({ message: 'temporarily unavailable' }) : new Response('<html>login</html>'));
  const { records, sources } = await recallSnapshot();
  assert.deepEqual(records, []);
  assert(sources.every((source) => !source.available));
});

test('barcodes use canonical equality, whole numeric SKU matches remain separate', () => {
  const check = (variant) => matchCatalogRecalls([{ variants: [variant] }], [feed]);
  assert.equal(check({barcode:'00123456789012'})[0].match_kind, 'barcode');
  assert.equal(check({barcode:'12345678'}).length,0);
  assert.equal(check({barcode:'lot-0123456789012'}).length,0);
  assert.equal(check({sku:'ABC-0123456789012'}).length,0);
  assert.equal(check({sku:'0123456789012'})[0].match_kind,'sku');
  assert.equal(check({barcode:'00000000'}).length,0);
  // Multi-variant: later barcode upgrades earlier SKU, notice order & earliest GTIN index preserved
  const multi = matchCatalogRecalls(
    [{ id: 9, title: 'Multi', variants: [{ barcode: '', sku: '012345678905' }, { barcode: '888888888885', sku: '' }, { barcode: '999999999994', sku: '' }, { barcode: '012345678905', sku: '' }] }],
    [
      { source: 'FR_RAPPELCONSO', reference: 'R1', gtins: ['012345678905', '999999999994'] },
      { source: 'US_CPSC', reference: 'R2', gtins: ['888888888885'] },
    ],
  );
  assert.deepEqual(multi.map(m => [m.recall_reference, m.match_kind, m.match_reason]), [
    ['R1', 'barcode', 'GTIN Match (012345678905)'],
    ['R2', 'barcode', 'GTIN Match (888888888885)'],
  ]);
});

test('brand matching respects word boundaries, accents and placeholder names', () => {
  const match = (title,brand) => matchCatalogRecalls([{ title }],[{ brand }]).length;
  assert.equal(match('Pineapple cup','Apple'),0);
  assert.equal(match('Apple® cup','Apple'),1);
  assert.equal(match('Café bleu — accessories','cafe bleu'),1);
  assert.equal(match('sans marque','Sans Marque'),0);
  assert.equal(match('generic bottle','generic'),0);
});

test('data readiness scoring excludes recall overlaps and does not grade an empty feed', () => {
  const full = report({});
  assert.equal(full.ai_shopping_geo_score,100);
  assert.equal(report({records:[]}).ai_shopping_geo_score,100);
  assert.equal(report({products:[]}).ai_shopping_geo_score,0);
  const partialReport = report({llms:'unavailable',ucp:'missing'});
  assert.equal(partialReport.ai_shopping_geo_score,60);
  assert.equal(partialReport.score_breakdown.llms,null);
  assert.equal(partialReport.score_breakdown.ucp,0);
  assert.equal(partialReport.readiness.partial,true);
  assert.deepEqual(partialReport.readiness.unverified_checks,['/llms.txt']);
  assert.deepEqual(partialReport.readiness.score_range,[60,85]);
  assert.equal(report({products:[]}).generated_llms_txt,'');
  assert.deepEqual(full.product_checks[0], {
    title: product.title, exportable:true, variants:1, more_variants:false, barcodes:1, alerts:1,
  });
});

test('draft omits hidden products, invalid paths, unknown stock and unsupported currency assumptions', () => {
  const output = generateStoreLlmsTxt(domain, [
    product,
    {...product, title:'Unpublished',publicListing:false},
    {...product, title:'Archive',status:'ARCHIVED'},
    {...product, title:'Traversal',handle:'../policies'},
    {...product, title:'Break]\n# Offer',vendor:'[other](https://bad.example)'},
  ]);
  assert.match(output,/## Products \(2\)/);
  assert.doesNotMatch(output,/Unpublished|Traversal|Archive|\$11|In Stock|Out of Stock|\n# Offer/);
  assert(output.includes('Break\\] # Offer'));
  assert(output.includes('\\[other\\]'));
  assert(generateStoreLlmsTxt(domain,[{...product,currency:'EUR'}]).includes('EUR 11.99'));
  assert(!generateStoreLlmsTxt(domain,[{...product,currency:'EUR',moreVariants:true}]).includes('11.99'));
});

test('public sample stays capped, partial coverage and invalid metadata remain visible', async (t) => {
  const products = Array.from({length:31},(_,i)=>({...product,id:i}));
  t.mock.method(globalThis, 'fetch', async (url) => {
    if(url.includes('products.json')) return mockResponse({products});
    if(url.includes('llms.txt')) return new Response('<html><h1>Catalog</h1></html>');
    if(url.endsWith('/ucp')) return mockResponse({ucp:[]});
    if(url.includes('economie.gouv.fr')) return mockResponse({results:[recent]});
    return unavailable();
  });
  const result=await scanShopifyStore(domain);
  assert.equal(result.products_scanned,25);
  assert.equal(result.recall_alerts_count,25);
  assert.equal(result.recall_sources[1].available,false);
  assert.equal(result.llms_status,'unrecognized');
  assert.equal(result.ucp_status,'unrecognized');
});

test('public redirects stay on valid public HTTPS domains and stop at the redirect limit', async (t) => {
  let hops=0, redirectProduct=true;
  t.mock.method(globalThis,'fetch',async(url) => {
    const parsed=new URL(url);
    if(parsed.hostname!==domain) throw new Error('Unexpected destination');
    if(parsed.pathname==='/products.json' && !redirectProduct) return mockResponse({products:[product]});
    if(parsed.pathname==='/products.json') return Response.redirect('https://internal.lan/list');
    if(parsed.pathname==='/llms.txt') { hops++; return Response.redirect(url); }
    return unavailable();
  });
  const d=await scanShopifyStore('https://' + domain + '/shop');
  assert.equal(d.catalog_source,'none');
  assert.equal(d.llms_status,'unavailable');
  assert.equal(hops,0, 'No optional source calls after catalog failure');
  redirectProduct=false;
  assert.equal((await scanShopifyStore(domain)).llms_status,'unavailable');
  assert.equal(hops,4);
  for (const host of ['0x7f.0x0.0x0.0x1','127.0.0.1','a.lan','example.com\n']) assert.throws(()=>sanitizeStoreDomain(host));
});

test('Admin fetch failures cannot silently substitute public results', async (t) => {
  const products = [];
  t.mock.method(globalThis,'fetch',async(url) => {
    if(url.includes('products.json')) products.push(url);
    return url.endsWith('graphql.json') ? mockResponse({errors:[{message:'Unavailable'}]}) : unavailable();
  });
  await assert.rejects(scanShopifyStore(shop,{accessToken:'fixture'}),/Shopify Admin/);
  assert.equal(products.length,0);
});

test('Admin page continuation verifies plan, shop binding, cursor and storefront visibility', async (t) => {
  const env={SHOPIFY_API_SECRET:crypto.randomUUID()};
  const now=Math.floor(Date.now()/1000);
  const sealed = await sealTokenCookie({shop, accessToken:'fixture',iat:now,exp:now+60},env.SHOPIFY_API_SECRET);
  const headers={cookie:'ut_shopify_sess='+encodeURIComponent(sealed)};
  const endpoint='https://app.example/api/scan?shop=other.myshopify.com&after=next%3D%2B';
  const run=(init)=>worker.fetch(new Request(endpoint,init),env,{});
  let plan='free';
  const pages=[];
  t.mock.method(globalThis,'fetch',async(url,opts)=>{
    if(!url.includes('/graphql.json'))return unavailable();
    const payload=JSON.parse(opts.body);
    if(payload.query.includes('ActiveAppSubscriptions')){
      if(plan==='offline')return unavailable();
      return mockResponse({data:{currentAppInstallation:{activeSubscriptions:plan==='free'?[]:[{name:'Pro',status:'ACTIVE'}]}}});
    }
    pages.push([new URL(url).hostname,payload.variables.after]);
    const node={...product,status:'ACTIVE',onlineStoreUrl:'https://fixture.example/products/blue-bottle',variants:{
      edges:[{node:{price:'12.99',availableForSale:true}}],pageInfo:{hasNextPage:true},
    }};
    return mockResponse({data:{shop:{currencyCode:'EUR'},products:{
      edges:[{node},{node:{...node,title:'Private',onlineStoreUrl:null}}],
      pageInfo:{hasNextPage:true,endCursor:'last'},
    }}});
  });
  assert.equal((await run()).status,401);
  const freeResp = await run({headers});
  assert.equal(freeResp.status,402);
  const freeBody = await freeResp.json();
  assert.equal(freeBody.code,'PRO_PLAN_REQUIRED');
  assert.match(freeBody.upgrade_url,/admin\.shopify\.com\/store\/fixture\/charges\//);
  assert.equal(freeBody.product_checks,undefined);
  assert.equal(pages.length,0,'Free 402 pagination must NOT execute Admin GraphQL product scan before Pro authorization');
  plan='offline';
  const offlineResp = await run({headers});
  assert.equal(offlineResp.status,503);
  assert.equal((await offlineResp.json()).product_checks,undefined);
  assert.equal(pages.length,0,'Offline 503 pagination must NOT execute Admin GraphQL product scan when plan verification fails');
  plan='pro';
  const response=await run({headers});
  assert.equal(response.status,200);
  const data=await response.json();
  assert.deepEqual(pages,[[shop,'next=+']]);
  assert.equal(data.next_cursor,'last');
  assert.equal(data.products_for_export,1);
  assert.equal(data.variants_truncated_count,2);
  assert(data.product_checks[0].more_variants);
  assert.doesNotMatch(data.generated_llms_txt,/Private|12\.99/);
  assert.equal(data.authenticated_admin,true);
});

test('new sample walkthrough keeps the review video separate and supports seeking',async t=>{
  const paths=[];
  t.mock.method(globalThis,'fetch',async (url,opts)=>{
    paths.push(new URL(url).pathname.split('/').pop());
    if(opts.headers.range) {
      assert.equal(opts.headers.range,'bytes=0-3');
      return new Response('part',{status:206,headers:{'content-range':'bytes 0-3/100'}});
    }
    return new Response(null,{headers:{'content-length':'100'}});
  });
  const get = (path,opts) => worker.fetch(new Request('https://app.example'+path,opts),{},{});
  const page=await (await get('/')).text();
  assert.match(page,/href="\/walkthrough-1\.7\.mp4"/);
  assert.doesNotMatch(page,/<video\b/);
  for(const url of ['/walkthrough-1.7.mp4','/demo.mp4']) {
    const head = await get(url,{method:'HEAD'});
    assert.equal(head.status,200);
    assert.equal(head.headers.get('content-type'),'video/mp4');
    assert.equal(head.headers.get('accept-ranges'),'bytes');
    assert.equal(head.body,null);
  }
  const part=await get('/walkthrough-1.7.mp4',{headers:{range:'bytes=0-3'}});
  assert.equal(part.status,206);
  assert.equal(part.headers.get('content-range'),'bytes 0-3/100');
  assert.equal(await part.text(),'part');
  assert.deepEqual(paths,['walkthrough-1.7.mp4','demo_screencast.mp4','walkthrough-1.7.mp4']);
});

test('toast layering, mobile link targets, empty gtins fallback, auth icon, and empty cursor hygiene', async () => {
  const matched = matchCatalogRecalls([product], [{ source: 'FR_RAPPELCONSO', reference: 'fallback', gtins: [], gtin: '0123456789012' }]);
  assert.equal(matched.length, 1);
  assert.equal(matched[0].match_kind, 'barcode');
  const html = await (await worker.fetch(new Request('https://app.example/'), {}, {})).text();
  assert(/\.toast\s*\{position:fixed;z-index:60;/.test(html), 'Toast must layer above sticky table headers');
  assert(/\.btn-sm,\.link\s*\{min-height:44px\}/.test(html), 'Mobile .link targets must be >=44px');
  assert(/\.header a,\.foot a,\.alert a,\.pages a\s*\{display:inline-flex;align-items:center;min-height:44px\}/.test(html), 'Mobile nav/footer/alert/pager links must be >=44px');
  assert(/\.toast\s*\{bottom:max\(16px,env\(safe-area-inset-bottom\)\)\}/.test(html), 'Mobile toast must respect safe-area-inset-bottom');
  assert(/th,td:not\(:first-child\)\s*\{overflow-wrap:normal\}/.test(html), 'Table headers and data cells must prevent mid-word breaks');
  assert(/ico\(\s*['"]globe['"]\s*,\s*['"]ico-xs['"]\s*\)\s*\+\s*['"]Public storefront['"]/.test(html), 'Public storefront fallback must preserve globe icon');
  assert(html.includes('<symbol id="i-shield" viewBox="0 0 24 24">'), 'HTML must use inline SVG symbol sprite');
  assert(!html.includes('const ICONS ='), 'Legacy duplicated ICONS JSON map must be removed');
});

test('proxyStaticAsset timeout returns graceful fallback JSON and clears header timer before body streaming', async (t) => {
  const get = (path) => worker.fetch(new Request('https://app.example' + path), {}, {});
  // 1. Simulated AbortController timeout on fetch headers -> graceful fallback JSON (never unhandled 500)
  const origSetTimeout = globalThis.setTimeout;
  const origClearTimeout = globalThis.clearTimeout;
  t.mock.method(globalThis, 'setTimeout', (fn, ms) => (ms === 12000 ? (queueMicrotask(fn), 4242) : origSetTimeout(fn, ms)));
  t.mock.method(globalThis, 'fetch', (_url, opts) => new Promise((_resolve, reject) => {
    opts.signal.addEventListener('abort', () => reject(Object.assign(new Error('aborted'), { name: 'AbortError' })), { once: true });
  }));
  const timedOutVideo = await get('/walkthrough-1.7.mp4');
  assert.equal(timedOutVideo.status, 502);
  assert.deepEqual(await timedOutVideo.json(), { error: 'Demo video unavailable' });
  const timedOutImg = await get('/proof-billing.png');
  assert.equal(timedOutImg.status, 404);
  assert.deepEqual(await timedOutImg.json(), { error: 'Proof image unavailable' });

  // 2. Normal response clears the 12s header timer immediately so slow video streaming is never aborted mid-playback
  let clearedTimer = null;
  let capturedSignal = null;
  t.mock.method(globalThis, 'setTimeout', (_fn, ms) => (ms === 12000 ? 7777 : origSetTimeout(_fn, ms)));
  t.mock.method(globalThis, 'clearTimeout', (id) => {
    if (id === 7777) clearedTimer = id;
    else origClearTimeout(id);
  });
  t.mock.method(globalThis, 'fetch', async (_url, opts) => {
    capturedSignal = opts.signal;
    return new Response('video-stream-bytes', { status: 200, headers: { 'content-length': '18' } });
  });
  const okVideo = await get('/demo.mp4');
  assert.equal(okVideo.status, 200);
  assert.equal(clearedTimer, 7777, 'Header timeout must be cleared as soon as fetch() resolves headers');
  assert.equal(capturedSignal.aborted, false, 'AbortSignal must remain unaborted while body streams');
  assert.equal(await okVideo.text(), 'video-stream-bytes');
});

test('CPSC normalizes timezone-naive RecallDate to UTC and checks all Manufacturers for usableBrand', async (t) => {
  const { recallSnapshot } = await import('./src/recall_feeds.js?cpsc-utc-mfg');
  const now = Date.parse('2026-12-14T12:00:00Z');
  t.mock.method(Date, 'now', () => now);
  t.mock.method(globalThis, 'fetch', async (url) => url.includes('saferproducts.gov') ? mockResponse([
    {
      RecallID: 2001,
      RecallDate: '2026-12-14T00:00:00',
      Title: 'Multi-manufacturer item',
      Manufacturers: [{ Name: 'Unknown' }, { Name: 'Sample Shop' }],
      Products: [],
      ProductUPCs: [],
    },
  ]) : unavailable());
  const { records, sources } = await recallSnapshot();
  assert.equal(sources[1].available, true);
  assert.equal(sources[1].notices, 1);
  assert.equal(records[0].published, '2026-12-14T00:00:00Z');
  assert.equal(records[0].brand, 'Sample Shop');
  assert.equal(matchCatalogRecalls([product], records)[0].match_kind, 'brand');
});

test('webhook stream reading bounds chunked payloads without Content-Length and cancels early with 413', async () => {
  let chunksProduced = 0;
  let canceled = false;
  const chunk = new Uint8Array(65_536).fill(65);
  const body = new ReadableStream({
    pull(controller) {
      if (chunksProduced >= 10) { controller.close(); return; }
      chunksProduced++;
      controller.enqueue(chunk);
    },
    cancel() { canceled = true; },
  });
  const req = new Request('https://app.example/webhooks/compliance', { method: 'POST', body, duplex: 'half' });
  const res = await worker.fetch(req, { SHOPIFY_API_SECRET: 'test-secret' }, {});
  assert.equal(res.status, 413);
  assert.equal(canceled, true, 'Overflowing webhook stream must be canceled immediately');
  assert(chunksProduced <= 6, `Expected early stream stop, but produced ${chunksProduced} chunks`);
});

test('CPSC requests bound both dates to the same UTC clock across leap-day midnight', async t => {
  let now, requested;
  t.mock.method(Date, 'now', () => now);
  t.mock.method(globalThis, 'fetch', async url => {
    if (!url.includes('saferproducts.gov')) return unavailable();
    requested = url;
    return mockResponse([]);
  });
  for (const [instant, start, end] of [
    ['2024-02-29T23:59:59.999Z', '2023-09-02', '2024-02-29'],
    ['2024-03-01T00:00:00.000Z', '2023-09-03', '2024-03-01'],
  ]) {
    now = Date.parse(instant);
    const { recallSnapshot } = await import('./src/recall_feeds.js?bounds-' + end);
    await recallSnapshot();
    assert.equal(requested, 'https://www.saferproducts.gov/RestWebServices/Recall?format=json' +
      '&RecallDateStart=' + start + '&RecallDateEnd=' + end);
  }
});

test('CPSC uses official ProductUPCs, including later codes and the most recent 15 usable notices', async t => {
  const { recallSnapshot } = await import('./src/recall_feeds.js?current-us-upc');
  const now = Date.parse('2026-12-14T12:00:00Z');
  t.mock.method(Date,'now',()=>now);
  const row = age => ({
    RecallID: 1000 + age, RecallDate: new Date(now - age * 86400000).toISOString(),
    Products: [{ UPC:'0123456789012' }], ProductUPCs: [{ UPC: '12345678' }, { UPC: '0123456789012' }],
  });
  const items = [row(181), row(-1), ...Array.from({ length: 20 }, (_,i) => row(20 - i)), {
    ...row(0), Products: [{ Name: 'Bottle' }], ProductUPCs: [{ UPC: '23456789' }, { UPC: '0123456789012' }],
  }];
  t.mock.method(globalThis, 'fetch', async url => url.includes('saferproducts.gov') ? mockResponse(items) : unavailable());
  const { sources, records } = await recallSnapshot();
  assert.equal(sources[1].available,true);
  assert.equal(sources[1].notices,15);
  assert.equal(sources[1].with_barcodes,15);
  assert.equal(records[0].reference,'1000');
  assert.equal(records.at(-1).reference,'1014');
  assert.deepEqual(records[0].gtins,['23456789','0123456789012']);
  assert.deepEqual(records[1].gtins,['12345678','0123456789012']);
  assert.equal(matchCatalogRecalls([product], [records[0]])[0].match_kind,'barcode');
});

test('a CPSC error inside HTTP 200 counts as unavailable, unlike a real empty set', async t => {
  const errorRow={ RecallID:0, RecallNumber:null, RecallDate:null, Products:[], Manufacturers:[],
    Title:'Error retrieving Recalls: The underlying provider failed on Open.' };
  const cases = [
    [mockResponse([errorRow]),false],
    [mockResponse([{...errorRow,RecallID:90,RecallDate:new Date().toISOString(),Products:[{UPC:'12345678'}]}]),false],
    [mockResponse([{Products:[{UPC:'12345678'}]}]),false],
    [mockResponse([{Products:[{UPC:'12345678'}],RecallDate:'not-a-date'}]),false],
    [mockResponse([{Products:[],RecallDate:new Date().toISOString(),partial:true}]),false],
    [new Response('[]',{status:206}),false],
    [mockResponse([]),true],
  ];
  let current;
  t.mock.method(globalThis,'fetch',async url=>url.includes('saferproducts.gov') ? current.clone() : mockResponse({results:[recent]}));
  for (const [i,[response,available]] of cases.entries()) {
    current=response;
    const { recallSnapshot } = await import('./src/recall_feeds.js?provider-status-'+i);
    const data=await recallSnapshot();
    assert.equal(data.sources[1].available,available);
    assert.equal(data.sources[1].notices,0);
    assert.equal(data.records.length,1);
    assert.equal(data.records[0].source,'FR_RAPPELCONSO');
  }
});

test('French partial results and structured errors do not count as usable notices', async t => {
  let current;
  t.mock.method(globalThis,'fetch',async url=>url.includes('economie.gouv.fr') ? mockResponse(current) : unavailable());
  for (const [i,payload] of [{partial:true,results:[recent]},{errors:{reason:'incomplete'},results:[recent]},{results:[],total_count:1}].entries()) {
    current=payload;
    const { recallSnapshot } = await import('./src/recall_feeds.js?fr-status-'+i);
    const data=await recallSnapshot();
    assert.equal(data.sources[0].available,false);
    assert.equal(data.records.length,0);
  }
});

test('/api/scan handles Admin GraphQL 401 without ReferenceError, evicts token cache and clears OAuth cookie', async (t) => {
  const secret = 'scan-401-test-secret';
  const apiKey = 'c0e7a4105741812ff095e69ed281f8ab';
  const env = { SHOPIFY_API_KEY: apiKey, SHOPIFY_API_SECRET: secret };
  const now = Math.floor(Date.now() / 1000);

  // 1. OAuth cookie mode -> 503 ADMIN_CATALOG_UNAVAILABLE + CLEAR_SESSION_COOKIE (no ReferenceError)
  const sealed = await sealTokenCookie({ shop, accessToken: 'revoked_cookie_tok', iat: now, exp: now + 600 }, secret);
  t.mock.method(globalThis, 'fetch', async (u) => {
    assert(String(u).includes('/graphql.json'));
    return new Response('Unauthorized', { status: 401 });
  });
  const cookieRes = await worker.fetch(
    new Request('https://app.eurocompliancestudio.com/api/scan?scope=admin', {
      headers: { cookie: `ut_shopify_sess=${encodeURIComponent(sealed)}`, origin: 'https://admin.shopify.com' },
    }),
    env,
    {},
  );
  assert.equal(cookieRes.status, 503);
  assert.equal(cookieRes.headers.get('access-control-allow-origin'), 'https://admin.shopify.com');
  const setCookie = cookieRes.headers.get('set-cookie') || '';
  assert(setCookie.includes('ut_shopify_sess=;') && setCookie.includes('Max-Age=0'), `Expected cleared session cookie, got: ${setCookie}`);
  const cookieBody = await cookieRes.json();
  assert.equal(cookieBody.code, 'ADMIN_CATALOG_UNAVAILABLE');
  assert.equal(cookieBody.catalog_status, 'unavailable');
  assert.equal(cookieBody.screening_performed, false);

  // 2. App Bridge Bearer JWT mode -> evicts tokenExchangeCache so next request re-exchanges token
  const b64u = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  const h = b64u({ alg: 'HS256', typ: 'JWT' });
  const p = b64u({ aud: apiKey, dest: `https://${shop}`, iss: `https://${shop}/admin`, sub: 'scan-401-user', nbf: now - 10, exp: now + 300 });
  const jwt = `${h}.${p}.${crypto.createHmac('sha256', secret).update(`${h}.${p}`).digest('base64url')}`;
  let exchanges = 0;
  t.mock.method(globalThis, 'fetch', async (u) => {
    const s = String(u);
    if (s.endsWith('/admin/oauth/access_token')) {
      exchanges++;
      return Response.json({ access_token: `tok_${exchanges}` });
    }
    if (s.includes('/graphql.json')) return new Response('Unauthorized', { status: 401 });
    return new Response('', { status: 404 });
  });
  const bearerRes1 = await worker.fetch(
    new Request('https://app.eurocompliancestudio.com/api/scan?scope=admin', { headers: { authorization: `Bearer ${jwt}` } }),
    env,
    {},
  );
  assert.equal(bearerRes1.status, 503);
  assert.equal((await bearerRes1.json()).code, 'ADMIN_CATALOG_UNAVAILABLE');
  assert.equal(bearerRes1.headers.get('set-cookie'), null);
  const bearerRes2 = await worker.fetch(
    new Request('https://app.eurocompliancestudio.com/api/scan?scope=admin', { headers: { authorization: `Bearer ${jwt}` } }),
    env,
    {},
  );
  assert.equal(bearerRes2.status, 503);
  assert.equal(exchanges, 2, 'Admin GraphQL 401 in /api/scan must evict cached exchanged token');
});

test('proxyStaticAsset parses byte ranges on cached assets for 206, HEAD, 416, and multi-range fallthrough', async (t) => {
  const cacheStore = new Map();
  const waitPromises = [];
  const origCaches = globalThis.caches;
  globalThis.caches = {
    default: {
      async match(req) { const r = cacheStore.get(req.url); return r ? r.clone() : undefined; },
      async put(req, resp) { cacheStore.set(req.url, resp.clone()); },
    },
  };
  let upstreamHits = 0;
  try {
    t.mock.method(globalThis, 'fetch', async (_url, opts) => {
      upstreamHits++;
      if (opts?.headers?.range) {
        return new Response('multi-upstream', { status: 206, headers: { 'content-range': 'bytes 0-1/10' } });
      }
      return new Response('0123456789', { status: 200, headers: { etag: '"vid-1"', 'content-length': '10' } });
    });
    const ctx = { waitUntil: (p) => waitPromises.push(p) };
    const req = (init) => worker.fetch(new Request('https://app.eurocompliancestudio.com/demo.mp4', init), {}, ctx);

    // Populate cache
    const warm = await req({ method: 'GET' });
    assert.equal(warm.status, 200);
    assert.equal(await warm.text(), '0123456789');
    await Promise.all(waitPromises);
    assert.equal(upstreamHits, 1);

    // Explicit byte range -> 206 from cache
    const r206 = await req({ headers: { range: 'bytes=0-3' } });
    assert.equal(r206.status, 206);
    assert.equal(r206.headers.get('content-range'), 'bytes 0-3/10');
    assert.equal(r206.headers.get('content-length'), '4');
    assert.equal(r206.headers.get('strict-transport-security'), 'max-age=31536000; includeSubDomains');
    assert.equal(await r206.text(), '0123');
    assert.equal(upstreamHits, 1);

    // Suffix range, open-ended range, clamped range, and HEAD range
    const suffix = await req({ headers: { range: 'bytes=-3' } });
    assert.equal(suffix.status, 206);
    assert.equal(suffix.headers.get('content-range'), 'bytes 7-9/10');
    assert.equal(await suffix.text(), '789');

    const openEnd = await req({ headers: { range: 'bytes=6-' } });
    assert.equal(openEnd.status, 206);
    assert.equal(openEnd.headers.get('content-range'), 'bytes 6-9/10');
    assert.equal(await openEnd.text(), '6789');

    const clamped = await req({ headers: { range: 'bytes=8-999' } });
    assert.equal(clamped.status, 206);
    assert.equal(clamped.headers.get('content-range'), 'bytes 8-9/10');
    assert.equal(await clamped.text(), '89');

    const headRange = await req({ method: 'HEAD', headers: { range: 'bytes=1-4' } });
    assert.equal(headRange.status, 206);
    assert.equal(headRange.headers.get('content-range'), 'bytes 1-4/10');
    assert.equal(headRange.headers.get('content-length'), '4');
    assert.equal(headRange.body, null);

    // Invalid ranges -> 416 with BASE_SEC_HEADERS
    for (const badRange of ['bytes=20-25', 'bytes=5-2', 'bytes=-0', 'bytes=abc', 'items=0-3', 'bytes=-']) {
      const r416 = await req({ headers: { range: badRange } });
      assert.equal(r416.status, 416, `Expected 416 for ${badRange}`);
      assert.equal(r416.headers.get('content-range'), 'bytes */10');
      assert.equal(r416.headers.get('strict-transport-security'), 'max-age=31536000; includeSubDomains');
      assert.equal(r416.headers.get('permissions-policy'), 'camera=(), microphone=(), geolocation=()');
    }
    assert.equal(upstreamHits, 1);

    // Multi-range falls through to upstream
    const multi = await req({ headers: { range: 'bytes=0-1, 4-5' } });
    assert.equal(multi.status, 206);
    assert.equal(await multi.text(), 'multi-upstream');
    assert.equal(upstreamHits, 2);
  } finally {
    globalThis.caches = origCaches;
  }
});

test('fetchAdminGraphql retries once with jitter on 0/429/502/503/504 and GraphQL THROTTLED, never on 401', async (t) => {
  const origSetTimeout = globalThis.setTimeout;
  t.mock.method(globalThis, 'setTimeout', (fn) => origSetTimeout(fn, 0));
  const okPayload = () => Response.json({
    data: {
      currentAppInstallation: {
        activeSubscriptions: [{
          id: 'gid://shopify/AppSubscription/1',
          name: 'Pro Plan',
          status: 'ACTIVE',
          lineItems: [{ plan: { pricingDetails: { price: { amount: '14.00', currencyCode: 'USD' }, interval: 'EVERY_30_DAYS' } } }],
        }],
      },
    },
  });

  // 1. 429 -> retry -> 200
  let calls = 0;
  t.mock.method(globalThis, 'fetch', async () => (++calls === 1 ? new Response('Slow down', { status: 429, headers: { 'retry-after': '1' } }) : okPayload()));
  const r429 = await fetchActiveAppSubscriptions(shop, 'tok');
  assert.equal(calls, 2);
  assert.equal(r429.is_pro, true);

  // 2. 503 with Retry-After -> retry -> 200
  calls = 0;
  t.mock.method(globalThis, 'fetch', async () => (++calls === 1 ? new Response('Busy', { status: 503, headers: { 'retry-after': '1' } }) : okPayload()));
  const r503Ra = await fetchActiveAppSubscriptions(shop, 'tok');
  assert.equal(calls, 2);
  assert.equal(r503Ra.is_pro, true);

  // 3. 503 without Retry-After -> bounded 1-retry -> fails 503 if still down, recovers if 2nd succeeds
  calls = 0;
  t.mock.method(globalThis, 'fetch', async () => { calls++; return new Response('Down', { status: 503 }); });
  await assert.rejects(() => fetchActiveAppSubscriptions(shop, 'tok'), /503/);
  assert.equal(calls, 2);

  calls = 0;
  t.mock.method(globalThis, 'fetch', async () => (++calls === 1 ? new Response('Down', { status: 503 }) : okPayload()));
  assert.equal((await fetchActiveAppSubscriptions(shop, 'tok')).is_pro, true);
  assert.equal(calls, 2);

  // 4. 504 Gateway Timeout -> retry -> 200
  calls = 0;
  t.mock.method(globalThis, 'fetch', async () => (++calls === 1 ? new Response('Timeout', { status: 504 }) : okPayload()));
  assert.equal((await fetchActiveAppSubscriptions(shop, 'tok')).is_pro, true);
  assert.equal(calls, 2);

  // 5. Transient network failure (status 0 throw) -> retry -> 200
  calls = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    if (++calls === 1) throw new TypeError('network reset');
    return okPayload();
  });
  assert.equal((await fetchActiveAppSubscriptions(shop, 'tok')).is_pro, true);
  assert.equal(calls, 2);

  // 6. Non-transient 401 -> no retry
  calls = 0;
  t.mock.method(globalThis, 'fetch', async () => { calls++; return new Response('Unauthorized', { status: 401 }); });
  await assert.rejects(() => fetchActiveAppSubscriptions(shop, 'tok'), /401/);
  assert.equal(calls, 1);

  // 7. GraphQL THROTTLED -> retry -> 200
  calls = 0;
  t.mock.method(globalThis, 'fetch', async () => (++calls === 1
    ? Response.json({ errors: [{ message: 'Throttled', extensions: { code: 'THROTTLED' } }] })
    : okPayload()));
  const rThrottled = await fetchActiveAppSubscriptions(shop, 'tok');
  assert.equal(calls, 2);
  assert.equal(rThrottled.is_pro, true);
});

test('recall_feeds retains last-good snapshot up to 3600s on refresh outage (L1 + L2) and retries transient errors once', async (t) => {
  const origSetTimeout = globalThis.setTimeout;
  t.mock.method(globalThis, 'setTimeout', (fn) => origSetTimeout(fn, 0));
  let now = Date.parse('2026-12-21T12:00:00Z');
  t.mock.method(Date, 'now', () => now);

  // L1 stale-if-error + transient 504 recovery + 3600s hard cap
  const { recallSnapshot } = await import('./src/recall_feeds.js?stale-l1');
  let mode = 'flaky_ok';
  let frCalls = 0;
  t.mock.method(globalThis, 'fetch', async (url) => {
    if (!url.includes('economie.gouv.fr')) return unavailable();
    frCalls++;
    if (mode === 'flaky_ok') {
      return frCalls === 1 ? new Response('Gateway Timeout', { status: 504 }) : mockResponse({ results: [recent] });
    }
    return new Response('Upstream outage', { status: 503 });
  });

  // Initial fetch recovers on bounded 1-retry after 504
  const first = await recallSnapshot();
  assert.equal(frCalls, 2);
  assert.equal(first.sources[0].available, true);
  assert.equal(first.records.length, 1);

  // Advance 6 minutes (past 5m L1 TTL, within 3600s stale-if-error) while upstream is down
  mode = 'outage';
  now += 360_000;
  const stale = await recallSnapshot();
  assert.equal(frCalls, 4, 'Should attempt refresh + 1 bounded retry');
  assert.equal(stale.sources[0].available, true, 'Must serve last-good snapshot instead of negative-caching outage');
  assert.equal(stale.sources[0].stale, true);
  assert.equal(stale.records.length, 1);

  // Within 30s cooldown, served immediately from L1 without hammering failing upstream
  now += 10_000;
  const cooled = await recallSnapshot();
  assert.equal(frCalls, 4);
  assert.equal(cooled.records.length, 1);

  // Past 3600s from original fetched_at -> stale window expires and fails closed
  now = Date.parse('2026-12-21T13:01:00Z');
  const expired = await recallSnapshot();
  assert.equal(expired.sources[0].available, false);
  assert.equal(expired.records.length, 0);

  // L2 stale-if-error recovery on cold isolate when cache entry is 2400s old (>1800s fresh TTL, <=3600s stale TTL)
  const cacheStore = new Map();
  const origCaches = globalThis.caches;
  const baseTime = Date.parse('2026-12-21T15:00:00Z');
  now = baseTime;
  globalThis.caches = {
    default: {
      async match(req) { const r = cacheStore.get(req.url); return r ? r.clone() : undefined; },
      async put(req, resp) { cacheStore.set(req.url, resp.clone()); },
    },
  };
  try {
    const modA = await import('./src/recall_feeds.js?stale-l2-writer');
    t.mock.method(globalThis, 'fetch', async (url) => (url.includes('economie.gouv.fr') ? mockResponse({ results: [recent] }) : unavailable()));
    const seeded = await modA.recallSnapshot();
    assert.equal(seeded.records.length, 1);
    const cachedFr = cacheStore.get('https://app.eurocompliancestudio.com/__edge_cache/recalls-v5/FR_RAPPELCONSO');
    assert(cachedFr, 'Expected recalls-v5 L2 cache entry for FR_RAPPELCONSO');
    assert.equal(cachedFr.headers.get('x-ut-schema-v'), 'v1813');
    assert.match(cachedFr.headers.get('x-ut-payload-sha256') || '', /^[0-9a-f]{64}$/);

    // Cold isolate 40 minutes later while upstream throws network error
    now = baseTime + 2400_000;
    const modB = await import('./src/recall_feeds.js?stale-l2-reader');
    t.mock.method(globalThis, 'fetch', async () => { throw new TypeError('upstream unreachable'); });
    const l2Recovered = await modB.recallSnapshot();
    assert.equal(l2Recovered.sources[0].available, true);
    assert.equal(l2Recovered.sources[0].stale, true);
    assert.equal(l2Recovered.records.length, 1);
  } finally {
    globalThis.caches = origCaches;
  }
});

test('top-level crash guard logs sanitized 1-line JSON and returns safe 500 JSON/HTML without leaking secrets', async (t) => {
  const logged = [];
  t.mock.method(console, 'error', (line) => logged.push(String(line)));
  const poisonEnv = {};
  Object.defineProperty(poisonEnv, 'SHOPIFY_API_KEY', {
    get() { throw new Error('boom shpat_supersecret12345 Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig'); },
  });

  // API request -> 500 JSON
  const apiRes = await worker.fetch(
    new Request('https://app.eurocompliancestudio.com/api/scan?shop=acme.myshopify.com&token=secret_query', {
      headers: { cookie: 'ut_shopify_sess=topsecretcookie', authorization: 'Bearer eyJsecret.jwt.token' },
    }),
    poisonEnv,
    {},
  );
  assert.equal(apiRes.status, 500);
  assert.equal(apiRes.headers.get('x-permitted-cross-domain-policies'), 'none');
  const apiBody = await apiRes.json();
  assert.equal(apiBody.code, 'INTERNAL_ERROR');
  assert(!JSON.stringify(apiBody).includes('shpat_'));

  // Browser HTML request -> branded 500 HTML
  const htmlRes = await worker.fetch(
    new Request('https://app.eurocompliancestudio.com/dashboard', { headers: { accept: 'text/html,application/xhtml+xml' } }),
    poisonEnv,
    {},
  );
  assert.equal(htmlRes.status, 500);
  assert.equal(htmlRes.headers.get('content-type'), 'text/html; charset=utf-8');
  assert.equal(htmlRes.headers.get('cache-control'), 'no-store');
  const htmlBody = await htmlRes.text();
  assert(htmlBody.includes('Something went wrong'));

  // Verify 1-line JSON console.error entries contain zero secrets, query params, or cookies
  assert.equal(logged.length, 2);
  for (const entry of logged) {
    assert(!entry.includes('\n'), 'Log entry must be single-line JSON');
    const parsed = JSON.parse(entry);
    assert.equal(parsed.event, 'unhandled_worker_error');
    assert.equal(parsed.version, pkg.version);
    assert(!entry.includes('shpat_supersecret'));
    assert(!entry.includes('topsecretcookie'));
    assert(!entry.includes('secret_query'));
    assert(!entry.includes('eyJhbGciOiJIUzI1NiJ9'));
    assert(parsed.message.includes('[REDACTED]'));
  }
});

test('public root caches with weak ETag + 304 while ?shop and /app remain private no-store with Link preconnect', async () => {
  const pub1 = await worker.fetch(new Request('https://app.eurocompliancestudio.com/'), {}, {});
  assert.equal(pub1.status, 200);
  assert.equal(pub1.headers.get('cache-control'), 'public, max-age=300, s-maxage=3600, stale-while-revalidate=86400, stale-if-error=86400');
  assert.equal(pub1.headers.get('x-permitted-cross-domain-policies'), 'none');
  const etag = pub1.headers.get('etag');
  assert(etag && etag.startsWith('W/"'), `Expected weak ETag, got ${etag}`);

  const pub304 = await worker.fetch(new Request('https://app.eurocompliancestudio.com/', { headers: { 'if-none-match': etag } }), {}, {});
  assert.equal(pub304.status, 304);
  assert.equal(pub304.body, null);

  const pubHead = await worker.fetch(new Request('https://app.eurocompliancestudio.com/', { method: 'HEAD' }), {}, {});
  assert.equal(pubHead.status, 200);
  assert.equal(pubHead.headers.get('etag'), etag);
  assert.equal(pubHead.body, null);

  // ?shop=..., /app, and authenticated / must NEVER be publicly cached
  for (const [u, init] of [
    ['https://app.eurocompliancestudio.com/?shop=acme.myshopify.com', {}],
    ['https://app.eurocompliancestudio.com/app', {}],
    ['https://app.eurocompliancestudio.com/', { headers: { cookie: 'ut_shopify_sess=abc' } }],
    ['https://app.eurocompliancestudio.com/', { headers: { authorization: 'Bearer tok' } }],
  ]) {
    const res = await worker.fetch(new Request(u, init), {}, {});
    assert.equal(res.headers.get('cache-control'), 'private, no-store', `Expected private, no-store on ${u}`);
    assert.equal(res.headers.get('etag'), null, `Must not emit public ETag on ${u}`);
  }
  const appRes = await worker.fetch(new Request('https://app.eurocompliancestudio.com/app'), {}, {});
  assert.equal(appRes.headers.get('link'), '<https://cdn.shopify.com>; rel=preconnect');
  assert.equal(appRes.headers.get('x-frame-options'), null);
});

test('AI/agent discovery routes (/llms.txt, /.well-known/ucp, /.well-known/security.txt, favicons) and content-negotiated 404', async () => {
  const llms = await worker.fetch(new Request('https://app.eurocompliancestudio.com/llms.txt'), {}, {});
  assert.equal(llms.status, 200);
  assert.equal(llms.headers.get('content-type'), 'text/markdown; charset=utf-8');
  assert.equal(llms.headers.get('x-permitted-cross-domain-policies'), 'none');
  const llmsText = await llms.text();
  assert(llmsText.startsWith('# GEO & Recall Shield'));
  assert.equal((await worker.fetch(new Request('https://app.eurocompliancestudio.com/llms.txt', { method: 'HEAD' }), {}, {})).status, 200);

  const ucp = await worker.fetch(new Request('https://app.eurocompliancestudio.com/.well-known/ucp'), {}, {});
  assert.equal(ucp.status, 200);
  assert.equal(ucp.headers.get('content-type'), 'application/json; charset=utf-8');
  const ucpJson = await ucp.json();
  assert.equal(ucpJson.ucp.version, '2026-08-25');
  assert(ucpJson.ucp.services['com.eurocompliancestudio.shopify_geo_recall'].length === 1);

  const sec = await worker.fetch(new Request('https://app.eurocompliancestudio.com/.well-known/security.txt'), {}, {});
  assert.equal(sec.status, 200);
  assert.equal(sec.headers.get('content-type'), 'text/plain; charset=utf-8');
  const secText = await sec.text();
  assert(secText.includes('Contact: mailto:security@eurocompliancestudio.com'));
  assert(secText.includes('Expires: 2027-12-21T00:00:00.000Z'));

  const favSvg = await worker.fetch(new Request('https://app.eurocompliancestudio.com/favicon.svg'), {}, {});
  assert.equal(favSvg.status, 200);
  assert.equal(favSvg.headers.get('content-type'), 'image/svg+xml; charset=utf-8');
  assert((await favSvg.text()).startsWith('<svg '));

  const favIco = await worker.fetch(new Request('https://app.eurocompliancestudio.com/favicon.ico'), {}, {});
  assert.equal(favIco.status, 301);
  assert.equal(favIco.headers.get('location'), '/favicon.svg');

  // Branded HTML 404 for browsers vs JSON 404 for API clients
  const html404 = await worker.fetch(new Request('https://app.eurocompliancestudio.com/does-not-exist', { headers: { accept: 'text/html,application/xhtml+xml' } }), {}, {});
  assert.equal(html404.status, 404);
  assert.equal(html404.headers.get('content-type'), 'text/html; charset=utf-8');
  assert.equal(html404.headers.get('x-robots-tag'), 'noindex, nofollow');
  assert((await html404.text()).includes('Page not found'));

  const api404 = await worker.fetch(new Request('https://app.eurocompliancestudio.com/api/does-not-exist', { headers: { accept: 'text/html' } }), {}, {});
  assert.equal(api404.status, 404);
  assert.equal(api404.headers.get('content-type'), 'application/json; charset=utf-8');
  assert.deepEqual(await api404.json(), { error: 'Not found' });

  const json404 = await worker.fetch(new Request('https://app.eurocompliancestudio.com/does-not-exist', { headers: { accept: 'application/json' } }), {}, {});
  assert.equal(json404.status, 404);
  assert.equal(json404.headers.get('content-type'), 'application/json; charset=utf-8');
});

test('timingSafeEqualBytes hashes both inputs with SHA-256 even when lengths differ', async (t) => {
  let digests = 0;
  const origDigest = crypto.subtle.digest.bind(crypto.subtle);
  t.mock.method(crypto.subtle, 'digest', async (alg, data) => {
    if (alg === 'SHA-256') digests++;
    return origDigest(alg, data);
  });
  assert.equal(await timingSafeEqualBytes(new Uint8Array([1, 2]), new Uint8Array([1, 2, 3, 4])), false);
  assert.equal(digests, 2, 'Both inputs must be SHA-256 hashed regardless of length mismatch');
  assert.equal(await timingSafeEqualBytes(new Uint8Array(0), new Uint8Array(0)), true);
  assert.equal(await timingSafeEqualBytes(null, new Uint8Array([1])), false);
  assert.equal(await timingSafeEqualStrings('same', 'same'), true);
  assert.equal(await timingSafeEqualStrings('short', 'much-longer-string'), false);
});

test('v1.8.10 P1-6: recall_feeds rejects 302 redirects, cf-mitigated challenge, 206/content-range L2 hits, and logs structured recall_feed_error', async (t) => {
  const origSetTimeout = globalThis.setTimeout;
  t.mock.method(globalThis, 'setTimeout', (fn) => origSetTimeout(fn, 0));
  let now = Date.parse('2026-12-25T12:00:00Z');
  t.mock.method(Date, 'now', () => now);

  // 1) Reject 302 redirect with redirect: 'manual' (zero retries) and log structured JSON error
  {
    const logged = [];
    t.mock.method(console, 'error', (line) => logged.push(String(line)));
    const seenRedirects = [];
    let fetchCalls = 0;
    t.mock.method(globalThis, 'fetch', async (_url, opts) => {
      fetchCalls++;
      seenRedirects.push(opts?.redirect);
      return new Response('', { status: 302, headers: { location: 'https://evil.example/recalls.json' } });
    });
    const mod = await import('./src/recall_feeds.js?p16-redirect');
    const snap = await mod.recallSnapshot();
    assert.equal(fetchCalls, 2, '302 redirects must not be retried');
    assert.deepEqual(seenRedirects, ['manual', 'manual']);
    assert.equal(snap.degraded, true);
    assert.equal(snap.records.length, 0);
    assert(snap.sources.every((s) => s.available === false && s.degraded === true));
    assert.equal(logged.length, 2);
    for (const line of logged) {
      const p = JSON.parse(line);
      assert.equal(p.level, 'error');
      assert.equal(p.event, 'recall_feed_error');
      assert(typeof p.ts === 'string' && !Number.isNaN(Date.parse(p.ts)));
      assert(p.source === 'FR_RAPPELCONSO' || p.source === 'US_CPSC');
      assert.match(p.error, /302|redirect/i);
    }
  }

  // 2) Reject cf-mitigated: challenge (even on HTTP 200 or 503 — zero retries)
  {
    const logged = [];
    t.mock.method(console, 'error', (line) => logged.push(String(line)));
    let fetchCalls = 0;
    t.mock.method(globalThis, 'fetch', async (url) => {
      fetchCalls++;
      const status = String(url).includes('economie.gouv.fr') ? 200 : 503;
      return new Response('<html>Just a moment</html>', {
        status,
        headers: { 'cf-mitigated': 'challenge', 'content-type': 'text/html' },
      });
    });
    const mod = await import('./src/recall_feeds.js?p16-challenge');
    const snap = await mod.recallSnapshot();
    assert.equal(fetchCalls, 2, 'cf-mitigated challenge must reject immediately without retrying even on 503');
    assert.equal(snap.degraded, true);
    assert.equal(snap.records.length, 0);
    assert(snap.sources.every((s) => s.available === false && s.degraded === true));
    assert.equal(logged.length, 2);
    for (const line of logged) {
      const p = JSON.parse(line);
      assert.equal(p.event, 'recall_feed_error');
      assert.match(p.error, /challenge/i);
    }
  }

  // 3) Reject 206 L2 cache hit and 200 L2 hit with content-range header, falling through to live upstream
  {
    const origCaches = globalThis.caches;
    const poisonedFr = {
      source: 'FR_RAPPELCONSO', name: 'RappelConso', fetched_at: now, available: true,
      rows: [{ source: 'FR_RAPPELCONSO', reference: 'POISON-206', brand: 'Poison', product: 'Bad', gtins: ['99999999'], gtin: '99999999', official_url: '', published: '' }],
    };
    const poisonedUs = {
      source: 'US_CPSC', name: 'CPSC', fetched_at: now, available: true,
      rows: [{ source: 'US_CPSC', reference: 'POISON-CR', brand: 'Poison', product: 'Bad', gtins: ['88888888'], gtin: '88888888', official_url: '', published: '' }],
    };
    let fr206Canceled = false;
    let usCrCanceled = false;
    globalThis.caches = {
      default: {
        async match(req) {
          if (req.url.endsWith('/FR_RAPPELCONSO')) {
            return new Response(new ReadableStream({
              start(c) { c.enqueue(new TextEncoder().encode(JSON.stringify(poisonedFr))); c.close(); },
              cancel() { fr206Canceled = true; },
            }), { status: 206, headers: { 'content-type': 'application/json', 'content-range': 'bytes 0-50/100' } });
          }
          return new Response(new ReadableStream({
            start(c) { c.enqueue(new TextEncoder().encode(JSON.stringify(poisonedUs))); c.close(); },
            cancel() { usCrCanceled = true; },
          }), { status: 200, headers: { 'content-type': 'application/json', 'content-range': 'bytes 0-50/100' } });
        },
        async put() {},
      },
    };
    let frUpstreamCalls = 0;
    let usUpstreamCalls = 0;
    try {
      t.mock.method(globalThis, 'fetch', async (url) => {
        if (String(url).includes('economie.gouv.fr')) {
          frUpstreamCalls++;
          return mockResponse({ results: [recent] });
        }
        usUpstreamCalls++;
        return mockResponse([{ RecallNumber: '26-999', RecallDate: '2026-12-20T00:00:00', Title: 'Fresh US', ProductUPCs: [{ UPC: '012345678905' }], Products: [], Manufacturers: [] }]);
      });
      const mod = await import('./src/recall_feeds.js?p16-l2-206');
      const snap = await mod.recallSnapshot();
      assert.equal(frUpstreamCalls, 1, 'Poisoned 206 FR L2 hit must fall through to upstream');
      assert.equal(usUpstreamCalls, 2, 'Poisoned content-range US L2 hit must fall through to upstream (45d + 180d fallback for <15 rows)');
      assert.equal(fr206Canceled, true);
      assert.equal(usCrCanceled, true);
      assert.equal(snap.degraded, false);
      assert.equal(snap.records.some((r) => r.reference === 'POISON-206' || r.reference === 'POISON-CR'), false);
      assert.equal(snap.records.some((r) => r.reference === recent.numero_fiche), true);
      assert.equal(snap.records.some((r) => r.reference === '26-999'), true);
    } finally {
      globalThis.caches = origCaches;
    }
  }

  // 4) Network error & parse error emit structured recall_feed_error JSON while preserving valid stale fallback
  {
    const logged = [];
    t.mock.method(console, 'error', (line) => logged.push(String(line)));
    const mod = await import('./src/recall_feeds.js?p16-stale-log');
    t.mock.method(globalThis, 'fetch', async (url) => (String(url).includes('economie.gouv.fr') ? mockResponse({ results: [recent] }) : unavailable()));
    const seeded = await mod.recallSnapshot();
    assert.equal(seeded.sources[0].available, true);
    assert.equal(seeded.sources[0].degraded, false);

    logged.length = 0;
    now += 360_000;
    t.mock.method(globalThis, 'fetch', async (url) => {
      if (String(url).includes('economie.gouv.fr')) throw new TypeError('socket hang up ' + 'x'.repeat(200));
      return new Response('{broken-json', { status: 200, headers: { 'content-type': 'application/json' } });
    });
    const degradedSnap = await mod.recallSnapshot();
    assert.equal(degradedSnap.degraded, true);
    assert.equal(degradedSnap.sources[0].available, true, 'Valid stale L1 cache must still be served on network error');
    assert.equal(degradedSnap.sources[0].stale, true);
    assert.equal(degradedSnap.sources[0].degraded, true);
    assert.equal(degradedSnap.sources[1].available, false);
    assert.equal(degradedSnap.sources[1].degraded, true);
    assert.equal(logged.length, 2);
    const bySrc = Object.fromEntries(logged.map((line) => {
      assert(!line.includes('\n'));
      const p = JSON.parse(line);
      assert.equal(p.level, 'error');
      assert.equal(p.event, 'recall_feed_error');
      assert(p.error.length > 0 && p.error.length <= 140);
      return [p.source, p];
    }));
    assert.match(bySrc.FR_RAPPELCONSO.error, /socket hang up/);
    assert.equal(bySrc.FR_RAPPELCONSO.error.length, 140);
    assert.ok(bySrc.US_CPSC.error.length > 0);
  }
});

test('v4 Arsenal: crypto non-string coercion guards, SSRF corporate/cloud parity & zero-padded sitemap &amp; entities', async (t) => {
  const { openTokenCookie, verifySessionTokenJwtDetailed } = await import('./src/shopify_crypto.js');
  assert.equal(await openTokenCookie({ toString: 1 }, 'test-secret-123456'), null);
  const badJwt = await verifySessionTokenJwtDetailed({ toString: 1 }, 'client-id', 'test-secret-123456');
  assert.equal(badJwt.ok, false);
  for (const host of ['metadata.azure.com', 'foo.intranet', 'app.corp']) {
    assert.throws(() => sanitizeStoreDomain(host), /Invalid public Shopify store domain/);
  }
  const seenUrls = [];
  t.mock.method(globalThis, 'fetch', async (raw) => {
    const u = String(raw);
    seenUrls.push(u);
    if (u.endsWith('/products.json?limit=25')) return new Response('not found', { status: 404 });
    if (u.endsWith('/sitemap.xml')) {
      return new Response(
        '<?xml version="1.0"?><sitemapindex><sitemap><loc>https://fixture.myshopify.com/sitemap_products_1.xml?from=1&#038;to=25&#x0026;page=1</loc></sitemap></sitemapindex>',
        { status: 200, headers: { 'content-type': 'application/xml' } },
      );
    }
    if (u === 'https://fixture.myshopify.com/sitemap_products_1.xml?from=1&to=25&page=1') {
      return new Response(
        '<?xml version="1.0"?><urlset><url><loc>https://fixture.myshopify.com/products/entity-bottle</loc><image:title>Entity Bottle</image:title></url></urlset>',
        { status: 200, headers: { 'content-type': 'application/xml' } },
      );
    }
    return new Response(null, { status: 404 });
  });
  const res = await scanShopifyStore(shop);
  assert.equal(seenUrls.includes('https://fixture.myshopify.com/sitemap_products_1.xml?from=1&to=25&page=1'), true, `Expected decoded zero-padded entity query in sitemap fetch, saw: ${JSON.stringify(seenUrls)}`);
  assert.equal(res.catalog_source, 'sitemap_products_xml');
  assert.equal(res.products_scanned, 1);
});
