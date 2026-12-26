/** Worker and rendered-client checks. No real store, account, or network required. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import worker from './src/index.js';
import { sealTokenCookie } from './src/shopify_crypto.js';
import { matchCatalogRecalls } from './src/recall_feeds.js';

const origin = 'https://app.example';
const scan = '/api/scan?shop=fixture.example';
const call = (path = scan, env = {}, headers) => worker.fetch(new Request(origin + path, {headers}), env, {});
const failed = (status = 503) => new Response(null, {status});
const product = {handle:'blue',title:'Blue bottle'};
const barcode = '0123456789012';
const notice = {source:'FR_RAPPELCONSO',reference:'demo',brand:'All bottles',gtins:[barcode],product:'Bottle recall'};
const snapshot = {records:[notice],sources:[{name:'RappelConso',available:true,notices:1,with_barcodes:1}]};
const csv = '\uFEFFHandle,Title,Vendor,Variant Barcode,Variant SKU\r\n'
  + 'private-item,"Private ""product"", red\nedition",Company,0123456789012,\r\n'
  + 'private-item,,,,12345678\r\nnext,Bottle,All bottles,,\r\n';

test('missing store and expired Admin first-page session do not request a public catalog', async t => {
  let count = 0;
  t.mock.method(globalThis,'fetch',async () => {count++;return failed();});
  assert.equal((await call('/api/scan')).status,400);
  assert.equal((await call(scan+'&scope=admin')).status,401);
  assert.equal(count,0);
});

test('Admin failure is 503, bound to the signed shop and without fallback', async t => {
  const env={SHOPIFY_API_SECRET:crypto.randomUUID()};
  const shop='fixture.myshopify.com';
  const now=Math.floor(Date.now()/1000);
  const sealed=await sealTokenCookie({shop,accessToken:'fixture',iat:now,exp:now+60},env.SHOPIFY_API_SECRET);
  const calls=[];
  t.mock.method(globalThis,'fetch',async url=>{ calls.push(new URL(url).hostname);return failed(); });
  const response=await call(scan+'&scope=admin',env,{cookie:'ut_shopify_sess='+encodeURIComponent(sealed)});
  assert.equal(response.status,503);
  assert.equal((await response.json()).code,'ADMIN_CATALOG_UNAVAILABLE');
  assert.deepEqual(calls,[shop,shop]);
});

test('denial, rate limiting, malformed data, transport errors and partial gateway responses fail closed', async t => {
  let response;
  const calls=[];
  t.mock.method(globalThis,'fetch',async url=>{calls.push(new URL(url).pathname);return response();});
  for(response of [()=>failed(401),()=>failed(403),()=>failed(429),()=>failed(503),()=>{throw Error('offline');},
    ()=>Response.json({products:[]},{status:206}),()=>Response.json({products:[],partial:true}),
    ()=>Response.json({products:[product]},{headers:{'Content-Range':'bytes 0-10/40'}}),
    ...[[null],null,{},[{},false]].map(variants=>()=>Response.json({products:[{...product,variants}]})),
    ()=>new Response('<html>Denied</html>'),()=>Response.json({products:[{}]}),()=>Response.json({error:'timeout',products:[]}),()=>Response.json({})]){
    calls.length=0;
    const r=await call();
    const result=await r.json();
    assert.equal(r.status,503);
    assert.equal(r.headers.get('cache-control'),'no-store');
    assert.equal(result.screening_performed,false);
    assert.equal(result.ai_shopping_geo_score,null);
    assert.equal(result.recall_alerts_count,null);
    assert.equal(result.global_recalls_checked,0);
    assert.deepEqual(calls,['/products.json']);
  }
});

test('a verified empty storefront is 200, distinct from an unavailable scan',async t=>{
  let count=0;
  t.mock.method(globalThis,'fetch', async()=>{count++;return Response.json({products:[]});});
  const r=await call();
  const d=await r.json();
  assert.equal(r.status,200);
  assert.equal(d.catalog_status,'empty');
  assert.equal(d.ai_shopping_geo_score,null);
  assert.equal(d.recall_alerts_count,null);
  assert.equal(d.screening_performed,false);
  assert.equal(count,1);
});

test('Shopify product sitemap discovery follows same-store entries and bounds coverage', async t=>{
  const seen=[];
  const index='<sitemapindex><sitemap><loc>https://other.example/sitemap_products_2.xml</loc></sitemap>'
    + '<sitemap><loc>https://fixture.example/sitemap_products_3.xml?from=1&amp;to=20</loc></sitemap></sitemapindex>';
  const loc='<url><loc>https://fixture.example/products/blue</loc><image:title>Blue &amp; green</image:title></url>';
  t.mock.method(globalThis,'fetch',async raw=>{
    const u=new URL(raw);
    seen.push(u.hostname+u.pathname+u.search);
    if(u.pathname==='/sitemap.xml')return new Response(index);
    if(u.pathname==='/sitemap_products_3.xml')return new Response('<urlset>'+loc+loc+'<url><loc>https://other.example/products/excluded</loc></url></urlset>');
    return failed(404);
  });
  const d=await (await call()).json();
  assert.equal(d.catalog_status,'partial');
  assert.equal(d.catalog_source,'sitemap_products_xml');
  assert.equal(d.products_scanned,1);
  assert.equal(d.product_checks[0].title,'Blue & green');
  assert.ok(seen.includes('fixture.example/sitemap_products_3.xml?from=1&to=20'));
  assert.equal(seen.some(x=>x.startsWith('other.example')),false);
});

test('malformed product rows make partial coverage visible',async t=>{
  t.mock.method(globalThis,'fetch',async url=>url.includes('/products.json') ?
    Response.json({products:[{},product]}) : failed());
  const d=await (await call()).json();
  assert.equal(d.catalog_status,'partial');
  assert.equal(d.skipped_products,1);
  assert.equal(d.products_scanned,1);
});

test('empty upstream snapshots do not declare negative results',async t=>{
  t.mock.method(globalThis,'fetch',async()=>failed());
  const r=await call('/api/recall-snapshot');
  assert.equal(r.status,503);
  assert.equal((await r.json()).code,'RECALL_SOURCES_UNAVAILABLE');
});

async function browser(request, path = '/'){
  const html=await (await call(path)).text();
  const scripts=[...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)].filter((m)=>!/\bsrc\s*=/i.test(m[1])).map((m)=>m[2]);
  const script=scripts[0];
  const elements=new Map();
  let openedUrl='', assignedUrl='', dialogOpened=false, dialogClosed=false;
  function el(id) {
    if(!elements.has(id))elements.set(id,{value:'fixture.example',innerHTML:'',attrs:{},
      setAttribute(k,v){this.attrs[k]=v;this[k]=v;},removeAttribute(k){delete this.attrs[k];},
      setCustomValidity(m){this.validationMessage=m;},reportValidity(){return !this.validationMessage;},
      addEventListener(){},showModal(){dialogOpened=true;},close(){dialogClosed=true;},
      classList:{add(){},remove(){}},focus(){}});
    return elements.get(id);
  }
  const win={
    addEventListener(){},
    open(u){openedUrl=u;return {};},
    location:{assign(u){assignedUrl=u;},href:''},
  };
  const exportsList = path === '/'
    ? 'parseMerchantProducts,csvMatcher,csvReview,checkLocalCsv,clearLocalReport,runScan,showReport,renderCoverage,saveReport,openManagedPricing,continueToPlans,openInstallDialog,applySessionShop'
    : 'runScan,showReport,renderCoverage,saveReport,openManagedPricing,continueToPlans,applySessionShop';
  const init=new Function('document','window','fetch','setTimeout','clearTimeout',script+`\nreturn {${exportsList}};`);
  return {
    ...init({getElementById:el},win,request,()=>1,()=>{}),
    el,
    html,
    getOpenedUrl:()=>openedUrl,
    getAssignedUrl:()=>assignedUrl || win.location.href,
    wasDialogOpened:()=>dialogOpened,
    wasDialogClosed:()=>dialogClosed,
  };
}

test('local file controls stay out of App Bridge pages',async()=>{
  assert.match(await (await call('/')).text(),/id="localProducts"/);
  assert.doesNotMatch(await (await call('/app')).text(),/id="localProducts"|function parseMerchantProducts/);
});

test('rendered standalone client parses legacy and current Shopify CSV formats and shares the matcher',async()=>{
  const c=await browser();
  const {products}=c.parseMerchantProducts(csv);
  assert.equal(products.length,2);
  assert.equal(products[0].variants.length,2);
  assert.equal(products[0].variants[0].barcode,barcode);
  assert.equal(products[0].title,'Private "product", red\nedition');
  assert.deepEqual(c.csvMatcher.matchCatalogRecalls(products,snapshot.records),matchCatalogRecalls(products,snapshot.records));
  assert.deepEqual(matchCatalogRecalls(products,snapshot.records).map(x=>x.match_kind),['barcode','brand']);
  const modern=c.parseMerchantProducts('URL handle,Title,SKU,Barcode\nfirst,Blue,0123456789012,123\n');
  assert.equal(modern.invalidCodes,1);
  assert.equal(c.csvMatcher.matchCatalogRecalls(modern.products,snapshot.records)[0].match_kind,'sku');
});

test('CSV vendor conflicts are rejected without echoing private names, missing vendors can be filled',async()=>{
  const c=await browser();
  const header='Handle,Title,Vendor\n';
  assert.throws(()=>c.parseMerchantProducts(header+'abc,Bottle,OneBrand\nabc,Bottle,OtherBrand'),
    /^Error: Conflicting vendors for the same handle in CSV record 3\.$/);
  const {products}=c.parseMerchantProducts(header+'abc,Bottle,\nabc,,All bottles\nabc,,');
  assert.equal(products[0].vendor,'All bottles');
  assert.equal(c.csvMatcher.matchCatalogRecalls(products,snapshot.records)[0].match_kind,'brand');
});

test('CSV caps and malformed exports are explicit',async()=>{
  const c=await browser();
  for(const bad of ['Title,Vendor\nA,B','Handle,Title\nx,"open','Handle,Title\nx,B,y','Handle,Title,Title\nx,A,B','Handle,Title\nx,A\nx,B','Handle,Title\n,No handle']){
    assert.throws(()=>c.parseMerchantProducts(bad));
  }
  const many='Handle,Title,Barcode\n'+Array.from({length:30},(_,i)=>'p'+i+',Name,12345678').join('\n');
  const sample=c.parseMerchantProducts(many);
  assert.equal(sample.products.length,25);
  assert.equal(sample.omitted,5);
  assert.match(c.csvReview(sample,snapshot),/Partial CSV sample/);
  const manyVariants=c.parseMerchantProducts('Handle,Title,Barcode\n'+'p,B,12345678\n'.repeat(12));
  assert.equal(manyVariants.products[0].variants.length,10);
  assert.equal(manyVariants.omitted,2);
});

test('public denial provides working recovery, CSV data never leaves the page or appears in its review',async()=>{
  const calls=[];
  const c=await browser(async(url,opts)=>{
    if(url.startsWith('/api/scan'))return Response.json({error:'Unavailable',catalog_status:'unavailable',code:'PUBLIC_CATALOG_RESTRICTED'},{status:503});
    calls.push([url,opts]);
    return Response.json(snapshot);
  });
  await c.runScan();
  const out=c.el('out');
  assert.match(out.innerHTML,/Storefront access restricted/);
  assert.match(out.innerHTML,/apps\.shopify\.com\/ultrathink-geo-recall-shield/);
  assert.match(out.innerHTML,/openLocalCsv/);
  const input={files:[new Blob([csv])],value:'sensitive.csv'};
  await c.checkLocalCsv(input);
  assert.equal(input.value,'');
  assert.equal(calls.length,1);
  const [[url,opts]]=calls;
  assert.equal(url,'/api/recall-snapshot');
  assert.equal(opts.credentials,'omit');
  assert.equal(opts.referrerPolicy,'no-referrer');
  assert.equal(opts.body,undefined);
  assert.equal(opts.headers,undefined);
  assert.match(out.innerHTML,/2 possible recall matches/);
  assert.match(out.innerHTML,/CSV record 2/);
  assert.doesNotMatch(out.innerHTML,/private-item|Private|0123456789012|sensitive\.csv|Save report/);
  c.clearLocalReport();
  assert.equal(out.innerHTML,'');
});

test('oversize files and upstream recall outages cannot yield an all-clear',async()=>{
  let requests=0;
  const c=await browser(async()=>{requests++;return failed();});
  await c.checkLocalCsv({files:[{size:2097153}]});
  assert.equal(requests,0);
  await c.checkLocalCsv({files:[new Blob([csv])]});
  assert.equal(requests,1);
  assert.match(c.el('out').innerHTML,/CSV review unavailable/);
  assert.doesNotMatch(c.el('out').innerHTML,/No overlaps/);
});

test('public snapshot returns normalized feed records and marks missing sources',async t=>{
  const future=Date.now()+3600000;
  t.mock.method(Date,'now',()=>future);
  t.mock.method(globalThis,'fetch',async url=>url.includes('economie.gouv.fr') ?
    Response.json({results:[{numero_fiche:'fixture',identification_produits:[barcode+'$lot 3'],libelle:'Bottle'}]}) : failed());
  const response=await call('/api/recall-snapshot');
  assert.equal(response.status,200);
  assert.equal(response.headers.get('cache-control'),'no-store');
  const data=await response.json();
  assert.equal(data.records[0].gtin,barcode);
  assert.equal(data.sources[0].notices,1);
  assert.equal(data.sources[1].available,false);
  assert.equal(Object.hasOwn(data,'products'),false);
  const c=await browser();
  assert.match(c.csvReview(c.parseMerchantProducts(csv),data),/Barcode match/);
});

test('source table distinguishes empty results from outages and keeps labels for small screens', async () => {
  const c=await browser();
  const sample=c.parseMerchantProducts('Handle,Title\nsample,Cup');
  const feed={name:'CPSC',available:false,notices:0,with_barcodes:0};
  const display=()=>c.csvReview(sample,{records:[notice],sources:[...snapshot.sources,feed]});
  const html = display();
  assert.match(html,/Partial recall screening/);
  assert.match(html,/Could not load CPSC/);
  assert.match(html,/coverage-table/);
  assert.match(html,/coverage-label/);
  assert.match(html,/Unavailable/);
  // Explicit ARIA roles on stacked .coverage-table and no duplicate aria-label on wrapper
  assert.match(html,/<div class="table coverage-table" tabindex="0"><table role="table" aria-label="Recall sources">/);
  assert.match(html,/<thead role="rowgroup"><tr role="row"><th scope="col" role="columnheader">/);
  assert.match(html,/<tbody role="rowgroup"><tr role="row"><td role="cell">/);
  feed.available=true;
  assert.match(display(),/No usable notices from CPSC/);
  assert.doesNotMatch(display(),/Could not load CPSC/);
  // No duplicate "Try again later." when feeds are unavailable
  const down = c.renderCoverage({
    global_recalls_checked: 0, products_with_barcodes: 1,
    recall_sources: [{ name: 'RappelConso', available: false, notices: 0, with_barcodes: 0 }],
  }, []);
  assert.match(down, /No usable notices were returned\. Could not load RappelConso\. Retry later\./);
  assert.doesNotMatch(down, /Try again later\./);
  // Singular vs plural skipped product notice, type="button" on report actions, and safe saveReport() when null
  assert.doesNotThrow(() => c.saveReport());
  c.showReport({
    store_domain: 'fixture.example', catalog_source: 'products_json', products_scanned: 1,
    products_with_barcodes: 1, global_recalls_checked: 1, skipped_products: 1,
    ai_shopping_geo_score: 50, recall_alerts: [], recall_sources: snapshot.sources,
    generated_llms_txt: '# fixture.example\n',
  }, 0);
  const oneSkipped = c.el('out').innerHTML;
  assert.match(oneSkipped, /1 incomplete product record was excluded\./);
  assert.match(oneSkipped, /<button type="button" class="btn btn-sm" onclick="saveReport\(\)">/);
  assert.match(oneSkipped, /<button type="button" class="btn btn-sm" onclick="copyLlms\(this\)">/);
  assert.match(oneSkipped, /<button type="button" class="btn btn-sm" onclick="downloadLlms\(\)">/);
});

test('CSV strips single leading apostrophe before digits and ignores alphanumeric SKUs for 10-variant cap', async () => {
  const c = await browser();
  // Leading single apostrophe before digits is stripped cleanly; double apostrophe and alpha text stay invalid
  const apoCsv = 'Handle,Title,Variant Barcode,Variant SKU\n'
    + "item-a,Flask,'0123456789012,\n"
    + "item-b,Cup,''0123456789012,\n"
    + "item-c,Mug,'abc,\n";
  const parsed = c.parseMerchantProducts(apoCsv);
  assert.equal(parsed.products[0].variants.length, 1);
  assert.equal(parsed.products[0].variants[0].barcode, barcode);
  assert.equal(parsed.invalidCodes, 2);
  assert.equal(c.csvMatcher.matchCatalogRecalls(parsed.products, snapshot.records)[0].match_kind, 'barcode');

  // 10 alphanumeric SKUs must NOT consume the 10-variant cap and drop variant 11's recalled barcode
  const multiSkuRows = Array.from({ length: 10 }, (_, i) => `shirt,Tee,,SHIRT-BLK-${i}`).join('\n');
  const multiCsv = `Handle,Title,Variant Barcode,Variant SKU\n${multiSkuRows}\nshirt,Tee,'${barcode},SHIRT-BLK-10\n`;
  const multi = c.parseMerchantProducts(multiCsv);
  assert.equal(multi.omitted, 0);
  assert.equal(multi.invalidCodes, 0);
  assert.equal(multi.products[0].variants.length, 1);
  assert.equal(multi.products[0].variants[0].barcode, barcode);
  assert.equal(c.csvMatcher.matchCatalogRecalls(multi.products, snapshot.records)[0].match_kind, 'barcode');
});

test('CSV busy state preserves spinner icon during checkLocalCsv', async () => {
  let busyHtml = '';
  const c = await browser(async () => {
    busyHtml = c.el('scanBtn').innerHTML;
    return Response.json(snapshot);
  });
  await c.checkLocalCsv({ files: [new Blob([csv])], value: 'products.csv' });
  assert(busyHtml.includes('ico spin') && busyHtml.includes('Reviewing CSV…'), `Expected spinner icon during CSV review, got: ${busyHtml}`);
});

test('sitemap decodes XML entities safely (amp last) and follows post-redirect storefront host', async (t) => {
  const indexXml = '<sitemapindex><sitemap><loc>https://custom.example/sitemap_products_1.xml</loc></sitemap></sitemapindex>';
  const prodXml = '<urlset><url><loc>https://custom.example/products/mug</loc>'
    + '<image:title>Kids&apos; &quot;Blue &amp; Green&quot; &lt;Cup&gt; &#39;XL&#39; &amp;quot;</image:title></url></urlset>';
  t.mock.method(globalThis, 'fetch', async (raw) => {
    const u = new URL(raw);
    if (u.hostname === 'fixture.myshopify.com' && u.pathname === '/sitemap.xml') {
      return Response.redirect('https://custom.example/sitemap.xml', 301);
    }
    if (u.hostname === 'custom.example' && u.pathname === '/sitemap.xml') return new Response(indexXml);
    if (u.hostname === 'custom.example' && u.pathname === '/sitemap_products_1.xml') return new Response(prodXml);
    return failed(404);
  });
  const d = await (await call('/api/scan?shop=fixture.myshopify.com')).json();
  assert.equal(d.catalog_source, 'sitemap_products_xml');
  assert.equal(d.products_scanned, 1);
  assert.equal(d.product_checks[0].title, `Kids' "Blue & Green" <Cup> 'XL' &quot;`);
  assert(d.generated_llms_txt.includes('https://custom.example/products/mug'), 'Expected redirected custom host in generated_llms_txt');
});

test('public landing page exposes Shopify App Store install CTAs and safe un-installed plan routing', async () => {
  const pub = await browser(undefined, '/');
  assert.match(pub.html, /id="installHeroBtn"[^>]*href="https:\/\/apps\.shopify\.com\/ultrathink-geo-recall-shield"[^>]*target="_blank"[^>]*rel="noopener noreferrer"[^>]*>[\s\S]*Install Free on Shopify App Store/);
  assert.match(pub.html, /href="#scanForm"[^>]*>[\s\S]*Free public catalog scan/);
  assert.match(pub.html, /id="managePlansLink"[^>]*href="https:\/\/apps\.shopify\.com\/ultrathink-geo-recall-shield"/);
  assert.match(pub.html, /id="btnChooseFree"[^>]*href="https:\/\/apps\.shopify\.com\/ultrathink-geo-recall-shield"/);
  assert.match(pub.html, /id="btnChoosePro"[^>]*href="https:\/\/apps\.shopify\.com\/ultrathink-geo-recall-shield"/);
  assert.match(pub.html, /id="directInstallBtn"/);
  assert.doesNotMatch(pub.html, /id="(?:managePlansLink|btnChooseFree|btnChoosePro)"[^>]*href="https:\/\/admin\.shopify\.com\//);
  assert(!/[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/u.test(pub.html), 'Public landing HTML must stay emoji-free');

  // Public successful scan on a custom domain shows App Store install card without bogus /auth?shop link
  pub.showReport({
    store_domain: 'colourpop.com', catalog_source: 'products_json', products_scanned: 5,
    products_with_barcodes: 4, global_recalls_checked: 20, ai_shopping_geo_score: 72,
    recall_alerts: [], recall_sources: snapshot.sources, generated_llms_txt: '# colourpop.com\n',
  }, 0);
  const customOut = pub.el('out').innerHTML;
  assert.match(customOut, /id="scanInstallCta"/);
  assert.match(customOut, /Install free on your Shopify store to auto-audit all SKUs/);
  assert.match(customOut, /href="https:\/\/apps\.shopify\.com\/ultrathink-geo-recall-shield"/);
  assert.match(customOut, /onclick="openInstallDialog\(\)"[^>]*>Install via \.myshopify\.com OAuth/);
  assert.doesNotMatch(customOut, /href="\/auth\?shop=/);

  // Public successful scan on a .myshopify.com store also offers a validated direct OAuth install link
  pub.el('shop').value = 'north-trail.myshopify.com';
  pub.showReport({
    store_domain: 'north-trail.myshopify.com', catalog_source: 'products_json', products_scanned: 3,
    products_with_barcodes: 3, global_recalls_checked: 20, ai_shopping_geo_score: 80,
    recall_alerts: [], recall_sources: snapshot.sources, generated_llms_txt: '# north-trail.myshopify.com\n',
  }, 0);
  const myshopifyOut = pub.el('out').innerHTML;
  assert.match(myshopifyOut, /id="scanInstallCta"/);
  assert.match(myshopifyOut, /href="\/auth\?shop=north-trail\.myshopify\.com"/);

  // Clicking Pro/Free/Manage on public landing page NEVER opens #planDialog or a dead-end admin.shopify.com billing URL
  let prevented = false;
  const planTarget = pub.openManagedPricing({ preventDefault() { prevented = true; } });
  assert.equal(planTarget, 'https://apps.shopify.com/ultrathink-geo-recall-shield');
  assert.equal(prevented, false, 'Public listing clicks should let the native target=_blank link open without blocking');
  assert.equal(pub.wasDialogOpened(), false);
  assert.doesNotMatch(pub.el('billingMsg').innerHTML, /admin\.shopify\.com/);

  // Submitting the direct-install dialog on public landing page routes to /auth?shop=<shop>, never admin billing
  pub.el('planShop').value = 'acme-shop.myshopify.com';
  let submitPrevented = false;
  const oauthTarget = pub.continueToPlans({ preventDefault() { submitPrevented = true; } });
  assert.equal(submitPrevented, true);
  assert.equal(pub.wasDialogClosed(), true);
  assert.equal(oauthTarget, '/auth?shop=acme-shop.myshopify.com');
  assert.equal(pub.getAssignedUrl(), '/auth?shop=acme-shop.myshopify.com');
  assert.doesNotMatch(pub.el('billingMsg').innerHTML, /admin\.shopify\.com\/store\/acme-shop\/charges/);

  // Once an authenticated Admin session is applied, public install prompts hide cleanly
  pub.applySessionShop('acme-shop.myshopify.com');
  assert.equal(pub.el('heroInstallCta').hidden, true);
  assert.equal(pub.el('directInstallRow').hidden, true);
  assert.equal(pub.el('btnChoosePro').attrs.href, 'https://admin.shopify.com/store/acme-shop/charges/ultrathink-geo-recall-shield/pricing_plans');
});

test('embedded Shopify Admin view omits public install CTAs and preserves Managed Pricing flow', async () => {
  const emb = await browser(undefined, '/app?shop=acme.myshopify.com&embedded=1');
  assert.doesNotMatch(emb.html, /id="heroInstallCta"|id="installHeroBtn"|id="directInstallBtn"|id="directInstallRow"/);
  assert.match(emb.html, /id="managePlansLink"[^>]*href="https:\/\/admin\.shopify\.com\/store\/acme\/charges\/ultrathink-geo-recall-shield\/pricing_plans"/);
  assert.match(emb.html, /Switch \/ Downgrade to Free/);

  // Embedded scan reports must NEVER show the public install prompt card
  emb.showReport({
    store_domain: 'acme.myshopify.com', catalog_source: 'products_json', products_scanned: 4,
    products_with_barcodes: 4, global_recalls_checked: 20, ai_shopping_geo_score: 90,
    recall_alerts: [], recall_sources: snapshot.sources, generated_llms_txt: '# acme.myshopify.com\n',
  }, 0);
  assert.doesNotMatch(emb.el('out').innerHTML, /id="scanInstallCta"|Install Free on Shopify App Store/);

  // Clicking Manage Plan / Upgrade in embedded Admin routes directly to Shopify Managed Pricing
  emb.el('shop').value = 'acme.myshopify.com';
  let prevented = false;
  const target = emb.openManagedPricing({ preventDefault() { prevented = true; } });
  assert.equal(prevented, true);
  assert.equal(target, 'https://admin.shopify.com/store/acme/charges/ultrathink-geo-recall-shield/pricing_plans');
  assert.equal(emb.getOpenedUrl(), 'https://admin.shopify.com/store/acme/charges/ultrathink-geo-recall-shield/pricing_plans');
});
