const $ = (id) => document.getElementById(id);
let lastLlms = '';
let authenticatedShop = '';
let isScanning = false;
let toastTimer = 0;
function esc(v){return String(v??'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');}
function ico(name, cls){return '<svg class="' + (cls || 'ico') + '" aria-hidden="true"><use href="#i-' + name + '"/></svg>';}
function showToast(message, tone){
  const el = $('toast');
  if(!el) return;
  const kind = tone === 'ok' || tone === 'error' ? tone : 'info';
  const iconName = kind === 'ok' ? 'checkCircle' : (kind === 'error' ? 'alertTriangle' : 'info');
  el.className = 'toast ' + kind;
  el.innerHTML = ico(iconName) + '<span>' + esc(message) + '</span>';
  el.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('show'), 3200);
}
function derivePricingUrl(shop){
  const s = String(shop||'').trim().toLowerCase();
  if(/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.myshopify\.com$/.test(s)){
    return 'https://admin.shopify.com/store/' + s.slice(0, -14) + '/charges/' + APP_HANDLE + '/pricing_plans';
  }
  return managedPricingUrl || ('https://admin.shopify.com/charges/' + APP_HANDLE + '/pricing_plans');
}
function syncPricingLinks(url){
  if(typeof url !== 'string' || !/^https:\/\/admin\.shopify\.com\//.test(url)) return;
  managedPricingUrl = url;
  for(const id of ['upgradeTopBtn','managePlansLink','btnChooseFree','btnChoosePro']){
    const el = $(id);
    if(el){
      el.setAttribute('href', url);
      el.setAttribute('target', '_top');
      el.removeAttribute('rel');
    }
  }
}
function pricingDomain(value){
  const raw = String(value || '').trim().toLowerCase().replace(/^https?:\/\//,'').split(/[/?#]/)[0];
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.myshopify\.com$/.test(raw) ? raw : '';
}
function openInstallDialog(){
  const shop = pricingDomain($('shop').value);
  if(shop) $('planShop').value = shop;
  $('planShop').setCustomValidity('');
  $('planDialog').showModal();
}
function continueToPlans(event){
  event.preventDefault();
  const input = $('planShop');
  const shop = pricingDomain(input.value);
  if(!shop){
    input.setCustomValidity('Use the full store name ending in .myshopify.com.');
    input.reportValidity();
    input.addEventListener('input',() => input.setCustomValidity(''),{once:true});
    return;
  }
  $('planDialog').close();
  return openManagedPricing(event, shop);
}
function openManagedPricing(ev, selected){
  const isEmbeddedSession = IS_EMBEDDED_APP || Boolean(authenticatedShop);
  if(!isEmbeddedSession){
    const directShop = pricingDomain(selected);
    if(directShop){
      if(ev && typeof ev.preventDefault === 'function') ev.preventDefault();
      const target = '/auth?shop=' + encodeURIComponent(directShop);
      const msg = $('billingMsg');
      if(msg) msg.innerHTML = ico('external', 'ico-xs') + '<span>Starting Shopify install for ' + esc(directShop) + '… <a class="notice-link" href="' + esc(target) + '">Continue to Shopify OAuth &rarr;</a></span>';
      showToast('Starting Shopify install…', 'info');
      try{ window.location.assign(target); }catch{ try{ window.location.href = target; }catch{} }
      return target;
    }
    const msg = $('billingMsg');
    if(msg) msg.innerHTML = ico('external', 'ico-xs') + '<span>Opening Shopify App Store listing… <a class="notice-link" href="' + esc(SHOPIFY_APP_URL) + '" target="_blank" rel="noopener noreferrer">Install Free on Shopify App Store &rarr;</a></span>';
    showToast('Opening Shopify App Store…', 'info');
    if(!ev || typeof ev.preventDefault !== 'function'){
      try{ window.open(SHOPIFY_APP_URL, '_blank', 'noopener,noreferrer'); }catch{}
    }
    return SHOPIFY_APP_URL;
  }
  if(ev && typeof ev.preventDefault === 'function') ev.preventDefault();
  const shop = authenticatedShop || selected || pricingDomain($('shop').value);
  if(!shop){
    $('planShop').setCustomValidity('');
    $('planDialog').showModal();
    return '';
  }
  const target = derivePricingUrl(shop);
  syncPricingLinks(target);
  const msg = $('billingMsg');
  if(msg) msg.innerHTML = ico('external', 'ico-xs') + '<span>Opening Shopify Managed Pricing plan picker… <a class="notice-link" href="' + esc(target) + '" target="_top">Continue to Shopify Plans &rarr;</a></span>';
  showToast('Opening Shopify Managed Pricing…', 'info');
  try{ if(window.open(target, '_top')) return target; }catch{}
  try{ (window.top || window).location.href = target; }catch{ window.open(target, '_blank', 'noopener'); }
  return target;
}
async function authHeaders(){
  try{
    if(window.shopify && typeof window.shopify.idToken === 'function'){
      const tok = await Promise.race([window.shopify.idToken(), new Promise((resolve) => setTimeout(resolve,3000))]);
      if(tok) return { Authorization: 'Bearer ' + tok };
    }
  }catch{}
  return {};
}
let isPro = false;
let currentReport = null;
let currentPage = 0;
let cursors = [null];
const fileLabels = { found:'Found', unrecognized:'Unrecognized', unavailable:'Unverified (storefront timed out — retry)', missing:'Missing' };
function setShopError(message){
  const errEl = $('shopErr');
  if(errEl) errEl.textContent = message || '';
  if(message) $('shop').setAttribute('aria-invalid','true');
  else $('shop').removeAttribute('aria-invalid');
}

function applySessionShop(shop){
  if(!shop) return;
  authenticatedShop = shop;
  setShopError('');
  $('shop').value = shop;
  $('shop').readOnly = true;
  syncPricingLinks(derivePricingUrl(shop));
  if($('intro')) $('intro').hidden = true;
  const heroCta = document.getElementById('heroInstallCta');
  if(heroCta) heroCta.hidden = true;
  const directRow = document.getElementById('directInstallRow');
  if(directRow) directRow.hidden = true;
  if($('managePlansLink')) $('managePlansLink').innerHTML = 'Manage plan in Shopify ' + ico('external','ico-xs');
  if($('authStatus')) $('authStatus').innerHTML = ico('checkCircle', 'ico-xs') + 'Shopify Admin';
  if($('shopHint')) $('shopHint').textContent = 'Linked to Shopify Admin. Each scan checks up to 50 products and 10 variants per product.';
}
function renderPlan(d){
  if(d?.authenticated && d.shop) applySessionShop(d.shop);
  if(!d?.authenticated || d.warning){
    $('planPill').textContent = 'Plan unavailable. Check billing in Shopify Admin.';
    return;
  }
  isPro = Boolean(d.is_pro);
  if(d.managed_pricing_url) syncPricingLinks(d.managed_pricing_url);
  $('planPill').innerHTML = 'Current plan · ' + esc(d.current_plan || (isPro ? 'Pro Plan' : 'Free Starter'));
  $('cardFree').classList.toggle('active', !isPro);
  $('cardPro').classList.toggle('active', isPro);
  $('freeBadge').textContent = isPro ? '' : 'Current plan';
  $('proBadge').textContent = isPro ? 'Current plan' : '7-day free trial';
  $('upgradeTopBtn').innerHTML = (isPro ? 'Manage Pro plan' : 'Upgrade to Pro · $14/mo') + ico('external','ico-xs');
  $('upgradeTopBtn').hidden = !authenticatedShop;
  $('btnChoosePro').innerHTML = (isPro ? 'Manage active Pro plan' : 'Upgrade to Pro · $14/mo') + ico('external','ico-xs');
  $('btnChooseFree').innerHTML = (isPro ? 'Downgrade to Free · $0/mo' : 'Manage Free Starter') + ico('external','ico-xs');
  if(currentReport?.next_cursor) updatePages();
}
async function refreshBillingStatus(){
  const headers = await authHeaders();
  const target = authenticatedShop || $('shop').value;
  const url = '/api/billing/status?shop=' + encodeURIComponent(target);
  try{
    let r = await fetch(url, { headers });
    let d = r.ok ? await r.json() : null;
    if((!r.ok || !d?.authenticated) && headers.Authorization){
      r = await fetch(url, { headers: await authHeaders() });
      d = r.ok ? await r.json() : null;
    }
    if(d?.authenticated || authenticatedShop || d?.warning) renderPlan(d);
    return Boolean(d?.authenticated);
  }catch{
    if(authenticatedShop) renderPlan(null);
    return false;
  }
}
function setScanBusy(busy){
  isScanning = busy;
  const btn = $('scanBtn');
  btn.disabled = busy;
  $('shop').readOnly = busy || Boolean(authenticatedShop);
  if($('sample')) $('sample').disabled = busy;
  const picker = document.getElementById('chooseCsv');
  if(picker) picker.disabled = busy;
  btn.setAttribute('aria-busy', String(busy));
  btn.innerHTML = busy ? ico('spinner', 'ico spin') + 'Scanning catalog…' : ico('scan') + 'Scan catalog';
  $('out').setAttribute('aria-busy',String(busy));
  $('out').querySelectorAll?.('.pages button').forEach((button) => { button.disabled = busy; });
}
function safeHttpUrl(raw){
  try {
    const url = new URL(raw);
    if(url.protocol === 'https:' && !url.username && !url.password && !url.port &&
       /(^|\.)(cpsc\.gov|saferproducts\.gov|rappel\.conso\.gouv\.fr)$/i.test(url.hostname)) return url.href;
  } catch {}
  return '';
}
function sourceName(src) {
  return ({
    shopify_admin_graphql:'Shopify Admin GraphQL', products_json:'Public catalog',
    sitemap_products_xml:'Product sitemap', demo:'Sample data', none:'No public catalog',
    US_CPSC:'US CPSC', FR_RAPPELCONSO:'RappelConso',
  })[src] || 'Storefront';
}
function note(title, description, tone=''){
  const roleAttr = tone === 'problem' ? ' role="alert"' : '';
  return '<div class="note' + (tone ? ' ' + tone : '') + '"' + roleAttr + '><strong>' + esc(title) + '</strong><p>' + esc(description) + '</p></div>';
}
function viewTable(headings, rows, name, stacked = false){
  const r = stacked ? { t:' role="table"', g:' role="rowgroup"', r:' role="row"', h:' role="columnheader"', d:' role="cell"' } : { t:'', g:'', r:'', h:'', d:'' };
  const cell = (value, index) => {
    const label = stacked && index ? '<span class="coverage-label" aria-hidden="true">' + esc(headings[index]) + '</span>' : '';
    return '<td' + r.d + '>' + label + esc(value) + '</td>';
  };
  return '<div class="table' + (stacked ? ' coverage-table' : '') + '" tabindex="0">'
    + '<table' + r.t + ' aria-label="' + esc(name) + '"><thead' + r.g + '><tr' + r.r + '>'
    + headings.map((label) => '<th scope="col"' + r.h + '>' + esc(label) + '</th>').join('')
    + '</tr></thead><tbody' + r.g + '>'
    + rows.map((row) => '<tr' + r.r + '>' + row.map(cell).join('') + '</tr>').join('')
    + '</tbody></table></div>';
}
function disclosure(title, contents){
  return '<details><summary>' + esc(title) + '</summary><div>' + contents + '</div></details>';
}
function renderAlerts(alerts){
  return alerts.map((alert) => {
    const official = safeHttpUrl(alert.official_url);
    const label = sourceName(alert.recall_source) + ' · ' + (alert.recall_reference || 'Reference unavailable');
    return '<article class="alert"><div class="bar"><strong>' + esc(alert.product_title || 'Product') + '</strong>'
      + '<span class="warn">' + esc(alert.match_reason || 'Check details') + '</span></div>'
      + '<p>' + esc(alert.recall_product || 'Review source details') + '</p><p>' + esc(label) + '</p>'
      + (official ? '<a href="' + esc(official) + '" target="_blank" rel="noopener noreferrer">Read official notice ' + ico('external','ico-xs') + '</a>' : '')
      + '</article>';
  }).join('');
}
function renderCoverage(d, alerts){
  const feeds = d.recall_sources || [];
  const missing = feeds.filter((feed) => !feed.available || !feed.notices);
  const reviewed = Number(d.global_recalls_checked) || 0;
  let title = 'No overlaps in the sampled notices';
  const hints = [];
  const unavailable = missing.filter(feed => !feed.available).map(feed => feed.name);
  const empty = missing.filter(feed => feed.available).map(feed => feed.name);
  if(alerts.length){
    title = alerts.length + (alerts.length === 1 ? ' possible recall match' : ' possible recall matches');
    hints.push('Compare the product, model and lot with each notice. A shared brand or SKU alone cannot confirm a recall.');
  }else if(!reviewed){
    title = 'Recall screening unavailable';
    hints.push(unavailable.length ? 'No usable notices were returned.' : 'No usable notices were returned. Try again later.');
  }else{
    hints.push('Only the sampled records were checked. Other notices may apply.');
  }
  if(missing.length){
    if(unavailable.length) hints.push('Could not load ' + unavailable.join(' and ') + '. Retry later.');
    if(empty.length) hints.push('No usable notices from ' + empty.join(' and ') + '.');
    if(!alerts.length && reviewed) title = 'Partial recall screening';
  }
  if(d.products_with_barcodes === 0) hints.push('No product barcodes were available for comparison.');
  else if(reviewed && feeds.length && !feeds.some((feed) => feed.with_barcodes)) hints.push('Only brand comparisons were possible. Sampled notices contained no usable barcodes.');
  const truncatedVariants = Number(d.variants_truncated_count) || (d.product_checks || []).filter((row) => row.more_variants).length;
  const truncatedNotice = truncatedVariants
    ? note(
        'Partial variant coverage',
        truncatedVariants + (truncatedVariants === 1 ? ' product has' : ' products have')
          + ' more than 10 variants. Variants 11+ were not recall-screened in this batch.',
        'caution',
      )
    : '';
  const sourceRows = feeds.map((feed) => [
    feed.name + (feed.stale ? ' (cached fallback)' : ''), feed.available ? feed.notices : 'Unavailable', feed.available ? feed.with_barcodes : '—',
    feed.fetched_at ? new Date(feed.fetched_at).toLocaleString() : 'Sample',
  ]);
  return note(title,hints.join(' '), alerts.length || missing.length || !reviewed || !d.products_with_barcodes ? 'caution' : '')
    + truncatedNotice
    + renderAlerts(alerts)
    + (feeds.length ? disclosure('Recall sources and coverage',
        viewTable(['Source','Notices','With codes','Checked'],sourceRows,'Recall sources',true)
        + '<p class="small">Up to 25 recent RappelConso entries and 15 CPSC notices from the past 180 days. Counts exclude records with no usable brand or identifier.</p>') : '');
}
function renderProducts(d){
  if(!d.product_checks?.length) return '';
  const rows = d.product_checks.map((row) => [
    row.title, row.barcodes + '/' + row.variants + (row.more_variants ? '+' : ''), row.exportable ? 'Included' : 'Omitted', d.global_recalls_checked ? row.alerts : '—'
  ]);
  return disclosure('Product checks · ' + rows.length,
    viewTable(['Product','Coded variants','Draft','Alerts'],rows,'Product results')
    + '<p class="small">A plus sign means additional variants were outside this scan. Only public listings with usable links enter the draft.</p>');
}
function readinessState(d){
  const points = d.score_breakdown;
  const llmsUnverified = d.llms_status === 'unavailable' || points?.llms === null;
  const ucpUnverified = d.ucp_status === 'unavailable' || points?.ucp === null;
  const partial = Boolean(d.readiness?.partial || llmsUnverified || ucpUnverified);
  const vp = Number(d.readiness?.verified_points);
  const vm = Number(d.readiness?.verified_max);
  const r0 = Number(d.readiness?.score_range?.[0]);
  const r1 = Number(d.readiness?.score_range?.[1]);
  const hasRange = Number.isFinite(r0) && Number.isFinite(r1);
  const hasVerified = Number.isFinite(vp) && Number.isFinite(vm) && vm > 0;
  return { points, llmsUnverified, ucpUnverified, partial, vp, vm, r0, r1, hasRange, hasVerified };
}
function renderReadiness(d){
  const st = readinessState(d);
  const points = st.points;
  if(!points) return '';
  const { llmsUnverified, ucpUnverified } = st;
  const rows = [
    ['Public listings', d.products_for_export + '/' + d.products_scanned, points.listings + '/40'],
    ['Products with barcodes', d.products_with_barcodes + '/' + d.products_scanned, points.identifiers + '/20'],
    ['/llms.txt', fileLabels[d.llms_status] || 'Unverified (storefront timed out — retry)', llmsUnverified ? 'Unverified (25 pts)' : points.llms + '/25'],
    ['/.well-known/ucp', fileLabels[d.ucp_status] || 'Unverified (storefront timed out — retry)', ucpUnverified ? 'Unverified (15 pts)' : points.ucp + '/15'],
  ];
  const next = [];
  if(d.products_with_barcodes < d.products_scanned) next.push('Review missing variant barcodes in Shopify. Public storefronts may omit these values.');
  if(d.products_for_export < d.products_scanned) next.push('Check which products should be published to the online store.');
  if(llmsUnverified) next.push('/llms.txt: Unverified (storefront timed out — retry). Score excludes these 25 points until verified.');
  else if(!d.has_llms_txt) next.push('Check /llms.txt on your storefront and review the draft below before publishing.');
  if(ucpUnverified) next.push('/.well-known/ucp: Unverified (storefront timed out — retry). Score excludes these 15 points until verified.');
  else if(!d.has_ucp_manifest) next.push('If your store supports Universal Commerce Protocol, check the manifest at /.well-known/ucp.');
  const partialSummary = st.partial && st.hasVerified && st.hasRange
    ? '<p class="small">Partial score: ' + esc(String(st.vp)) + '/' + esc(String(st.vm)) + ' verified points (range ' + esc(String(st.r0)) + '–' + esc(String(st.r1)) + '/100). Retry unverified storefront checks.</p>'
    : '';
  return disclosure('Data readiness score and next steps',
    viewTable(['Signal','Result','Points'],rows,'Data readiness')
    + partialSummary
    + '<p class="small">Our score measures signals we could verify. It cannot predict shopping rankings or product safety.</p>'
    + (next.length ? '<ul class="guidance">' + next.map((item) => '<li>' + esc(item) + '</li>').join('') + '</ul>' : ''));
}
function renderDraft(d){
  if(!lastLlms) return note('No public links to export','Review which products are published to the online store before creating a draft.','caution');
  return '<div class="index-box"><div class="bar"><h3>llms.txt draft</h3><div class="row">'
    + '<button type="button" class="btn btn-sm" onclick="copyLlms(this)">' + ico('copy','ico-xs') + 'Copy</button>'
    + '<button type="button" class="btn btn-sm" onclick="downloadLlms()">' + ico('download','ico-xs') + 'Save llms.txt</button></div></div>'
    + '<p>Review these links and merge this batch with any existing file before publishing.</p>'
    + '<pre tabindex="0" aria-label="Generated llms.txt">' + esc(lastLlms) + '</pre></div>';
}
function metric(label, value, detail, tone=''){
  return '<div class="cell"><span class="small">' + esc(label) + '</span><strong class="' + tone + '">' + esc(value) + '</strong>' + detail + '</div>';
}
function publicRecovery(){
  const local = typeof openLocalCsv === 'function' ?
    '<button type="button" class="btn btn-sm" onclick="openLocalCsv()">Check a local CSV</button>' :
    '<a class="btn btn-sm" href="/#csvReview" target="_blank" rel="noopener noreferrer">Open local CSV review</a>';
  return '<div class="row recovery">' + local
    + '<a class="btn primary btn-sm" href="' + esc(SHOPIFY_APP_URL) + '" target="_blank" rel="noopener noreferrer">Install Free on Shopify App Store ' + ico('external','ico-xs') + '</a>'
    + '<button class="link" type="button" onclick="showSample()">See sample report</button></div>';
}
function renderInstallPrompt(d){
  if(IS_EMBEDDED_APP || authenticatedShop || d.authenticated_admin || d.catalog_source === 'shopify_admin_graphql') return '';
  const myshopify = pricingDomain(d.store_domain || $('shop')?.value || '');
  const direct = myshopify
    ? '<a class="btn btn-sm" href="/auth?shop=' + encodeURIComponent(myshopify) + '">Install on ' + esc(myshopify) + ' ' + ico('arrow','ico-xs') + '</a>'
    : '<button type="button" class="btn btn-sm" onclick="openInstallDialog()">Install via .myshopify.com OAuth ' + ico('arrow','ico-xs') + '</button>';
  return '<div class="install-card" id="scanInstallCta"><div>'
    + '<strong>' + ico('shield','ico-xs') + 'Install free on your Shopify store</strong>'
    + '<p>Install free on your Shopify store to auto-audit all SKUs &amp; download your <code>/llms.txt</code>.</p></div>'
    + '<div class="row">'
    + '<a class="btn primary btn-sm" href="' + esc(SHOPIFY_APP_URL) + '" target="_blank" rel="noopener noreferrer">Install Free on Shopify App Store ' + ico('external','ico-xs') + '</a>'
    + direct + '</div></div>';
}
function renderReport(d){
  const total = Number(d.products_scanned) || 0;
  const checked = Number(d.global_recalls_checked) || 0;
  const alerts = d.recall_alerts || [];
  const domain = d.store_domain || $('shop').value;
  const page = d.authenticated_admin ? ' · Batch ' + (currentPage + 1) : '';
  const timestamp = d.scanned_at ? ' · ' + new Date(d.scanned_at).toLocaleString() : '';
  const heading = (d.sample ? 'Sample report · ' : '') + domain;
  const start = '<div class="report"><div class="bar report-top"><div><h2>' + esc(heading) + '</h2><p class="small">' +
    esc(sourceName(d.catalog_source) + page + timestamp) + '</p></div>';
  if(!total){
    return start + '</div>' + note('No products to check',d.authenticated_admin ?
      'No products were returned for this batch. Try the first page again.' :
      'The public feed returned no products. No screening was performed. Check the store URL or review a product export.','caution')
      + (d.authenticated_admin ? '' : publicRecovery()) + '</div>';
  }
  const score = Math.max(0,Math.min(100,Number(d.ai_shopping_geo_score) || 0));
  const st = readinessState(d);
  const partialReadiness = st.partial;
  const scoreValue = partialReadiness && st.hasRange && st.r1 > st.r0
    ? st.r0 + '–' + st.r1 + '/100'
    : score + '/100';
  const meter = '<span class="meter" aria-hidden="true"><i style="--percentage:' + score + '%"></i></span>'
    + (partialReadiness
      ? '<span class="number">Partial · ' + (st.hasVerified ? esc(String(st.vp)) + '/' + esc(String(st.vm)) + ' verified' : 'retry unverified checks') + '</span>'
      : '');
  return start + '<button type="button" class="btn btn-sm" onclick="saveReport()">' + ico('download','ico-xs') + 'Save report</button></div>'
    + (d.sample ? '<p class="small">Fictional products and notices. No store was scanned.</p>' : '')
    + (d.catalog_source === 'sitemap_products_xml' ? note('Listings only','The public sitemap provides product links and titles. This check cannot verify barcodes, stock or variants.','caution') : '')
    + (d.skipped_products ? note('Partial catalog',d.skipped_products + (d.skipped_products === 1 ? ' incomplete product record was excluded.' : ' incomplete product records were excluded.'),'caution') : '')
    + '<div class="kpi">' + metric('Data readiness',scoreValue,meter,partialReadiness ? 'warn' : 'good')
    + metric('Products',total,'<span class="number">' + (Number(d.products_with_barcodes) || 0) + ' with codes</span>')
    + metric('Notices',checked,'<span class="number">Sampled</span>')
    + metric('Possible matches',checked ? alerts.length : '—','<span class="number">' + (alerts.length ? 'Review below' : checked ? 'In this sample' : 'Unavailable') + '</span>',alerts.length ? 'warn' : '')
    + '</div>' + renderCoverage(d,alerts) + renderProducts(d) + renderReadiness(d)
    + renderDraft(d) + renderInstallPrompt(d) + '<div class="bar pages"></div></div>';
}

async function copyLlms(btn){
  if(!lastLlms) return;
  let copied = false;
  try{
    if(navigator.clipboard && typeof navigator.clipboard.writeText === 'function'){
      await navigator.clipboard.writeText(lastLlms);
      copied = true;
    }
  }catch{}
  if(!copied){
    try{
      const ta = document.createElement('textarea');
      ta.value = lastLlms;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      try { copied = document.execCommand('copy'); } finally { ta.remove(); btn?.focus(); }
    }catch{}
  }
  if(copied){
    showToast('Copied /llms.txt to clipboard', 'ok');
    if(btn){
      btn.innerHTML = ico('check', 'ico-xs') + '<span>Copied</span>';
      clearTimeout(btn._copyTimer);
      btn._copyTimer = setTimeout(() => { btn.innerHTML = ico('copy', 'ico-xs') + '<span>Copy</span>'; }, 1800);
    }
  }else{
    showToast('Clipboard access blocked — copy from preview below', 'error');
  }
}
function updatePages(){
  const nav = $('out').querySelector?.('.pages');
  if(!nav || !currentReport?.authenticated_admin || (!currentPage && !currentReport.next_cursor)) return;
  const previous = currentPage > 0 ? '<button type="button" class="btn btn-sm" onclick="runScan(currentPage-1)">Previous batch</button>' : '';
  const next = currentReport.next_cursor ? isPro ?
    '<button type="button" class="btn btn-sm" onclick="runScan(currentPage+1)">Next batch ' + ico('arrow') + '</button>' :
    '<a href="#billingCard">Continue with Pro</a>' : '';
  nav.innerHTML = previous + '<span class="small">Batch ' + (currentPage + 1) + ' · Save each batch separately</span>' + next;
}
function showReport(data, page){
  currentReport = data;
  currentPage = page;
  cursors = page === 0 ? [null] : cursors.slice(0, page + 1);
  if(data.next_cursor) cursors.push(data.next_cursor);
  lastLlms = data.generated_llms_txt || '';
  $('out').innerHTML = renderReport(data);
  updatePages();
  if($('intro')) $('intro').hidden = true;
  $('out').focus?.({preventScroll:true});
  $('out').querySelector?.('.report-top')?.scrollIntoView({block:'nearest'});
}
function showSample(){
  if(isScanning || authenticatedShop) return;
  setShopError('');
  showReport(demo,0);
  showToast('Sample report opened','ok');
}
function handleScanSubmit(ev){
  ev.preventDefault();
  runScan();
}
async function runScan(page=0){
  if(isScanning) return;
  const shop = authenticatedShop || $('shop').value.trim();
  const out = $('out');
  if(!shop){
    setShopError('Enter a store domain to scan.');
    $('shop').focus?.();
    showToast('Enter a store domain to scan','error');
    return;
  }
  const cursor = cursors[page];
  if(page && !cursor) return;
  setShopError('');
  const preserve = currentReport && currentReport.authenticated_admin && currentReport.store_domain === shop;
  if(!preserve) {
    currentReport = null;
    lastLlms = '';
    out.innerHTML = '<div class="skel-wrap" role="status">Reading products and checking recall sources…<span class="skel"></span><span class="skel"></span></div>';
  }
  if($('toast')) $('toast').classList.remove('show');
  setScanBusy(true);
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(),30000);
  try{
    const headers = await authHeaders();
    const query = encodeURIComponent(shop) + (authenticatedShop ? '&scope=admin' : '') + (cursor ? '&after=' + encodeURIComponent(cursor) : '');
    const r = await fetch('/api/scan?shop=' + query, { headers, signal: controller.signal });
    const d = await r.json().catch(() => null);
    if(!r.ok && d?.catalog_status === 'unavailable' && !authenticatedShop && d.code?.startsWith('PUBLIC_')){
      const blocked = d.code === 'PUBLIC_CATALOG_RESTRICTED';
      out.innerHTML = note(blocked ? 'Storefront access restricted' : 'Public catalog unavailable',d.error,'caution') + publicRecovery();
      if($('intro')) $('intro').hidden = true;
      out.focus?.({preventScroll:true});
      return;
    }
    if(!r.ok || !d) throw new Error(d?.error || 'The server could not complete this scan. Try again.');
    if(authenticatedShop && d.store_domain && d.store_domain !== authenticatedShop) throw new Error('Reopen this app in the correct Shopify store.');
    if(authenticatedShop && d.authenticated_admin === false) throw new Error('The Admin session ended. Reopen the app in Shopify to check private products.');
    if(d.authenticated_admin && d.store_domain) applySessionShop(d.store_domain);
    showReport(d,page);
    const total = Number(d.products_scanned);
    const alerts = d.recall_alerts?.length || 0;
    if(!total) showToast('No products to check','info');
    else if(d.screening_performed === false) showToast('Catalog loaded. Recall checks unavailable.','info');
    else if(alerts) showToast(alerts + (alerts === 1 ? ' possible match' : ' possible matches') + ' to review','info');
    else showToast(total + (total === 1 ? ' product checked' : ' products checked'), 'ok');
  }catch(err){
    const message = err.name === 'AbortError' ? 'The scan timed out. Please retry.' : err.message || 'Check your connection and try again.';
    if(preserve) {
      out.innerHTML = note('Previous batch still shown',message,'caution') + renderReport(currentReport);
      updatePages();
      out.focus?.({preventScroll:true});
    } else {
      out.innerHTML = note('Catalog scan failed',message,'problem');
      if($('intro')) $('intro').hidden = Boolean(authenticatedShop);
    }
    if(/invalid public/i.test(message)) {
      setShopError(message);
      $('shop').focus?.();
    }
    showToast(message,'error');
  }finally{
    clearTimeout(timeout);
    setScanBusy(false);
  }
}
function downloadFile(name, content, type){
  if(!content) return;
  const file = URL.createObjectURL(new Blob([content], {type}));
  const a = document.createElement('a');
  a.href = file;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(file), 2000);
  showToast('Download started · ' + name, 'ok');
}
function downloadLlms(){
  downloadFile('llms.txt', lastLlms, 'text/plain;charset=utf-8');
}
function saveReport(){
  if(!currentReport) return;
  const { next_cursor, ...report } = currentReport;
  const filename = report.sample ? 'sample-scan' : report.store_domain + '-scan-' + (currentPage+1);
  downloadFile(filename + '.json',JSON.stringify(report,null,2),'application/json');
}
async function pingEmbeddedSession(){
  try{
    const autoRes = await fetch('/api/session-check');
    if(autoRes.ok) {
      const d = await autoRes.json();
      if(d.shop) { applySessionShop(d.shop); return true; }
    }
  }catch{}
  const headers = await authHeaders();
  if(!headers.Authorization) return false;
  try {
    const r = await fetch('/api/session-check', { headers });
    if(r.ok) {
      const d = await r.json();
      if(d.shop) { applySessionShop(d.shop); return true; }
    }
  }catch{}
  return false;
}
window.addEventListener('DOMContentLoaded', async () => {
  const art = document.querySelector('.art');
  const motion = matchMedia('(prefers-reduced-motion: no-preference) and (pointer:fine)');
  if(art){
    let artRect = null, artRaf = 0, artY = 0;
    const clearArtRect = () => { artRect = null; };
    window.addEventListener('scroll', clearArtRect, { passive: true });
    window.addEventListener('resize', clearArtRect, { passive: true });
    art.addEventListener('pointerenter', () => { if(motion.matches) artRect = art.getBoundingClientRect(); });
    art.addEventListener('pointermove', (event) => {
      if(!motion.matches) return;
      artY = event.clientY;
      if(artRaf) return;
      artRaf = requestAnimationFrame(() => {
        artRaf = 0;
        const area = artRect || (artRect = art.getBoundingClientRect());
        if(!area.height) return;
        const position = (artY - area.top) / area.height - .5;
        art.style.setProperty('--scan-y',(position*50).toFixed(1) + 'px');
        art.style.setProperty('--lift',(-position*6).toFixed(1) + 'px');
      });
    });
    art.addEventListener('pointerleave', () => {
      if(artRaf){ cancelAnimationFrame(artRaf); artRaf = 0; }
      artRect = null;
      art.style.removeProperty('--scan-y');art.style.removeProperty('--lift');
    });
  }
  $('shop').addEventListener('input', () => {
    setShopError('');
    if(!authenticatedShop && !isScanning && $('out').innerHTML){
      $('out').innerHTML = '';
      currentReport = null;
      lastLlms = '';
      $('intro').hidden = false;
    }
  });
  if(location.hash === '#csvReview' && typeof openLocalCsv === 'function'){
    openLocalCsv();
    return;
  }
  const params = new URLSearchParams(location.search);
  const embedded = params.has('host') || params.has('embedded') || params.has('id_token');
  if(embedded){
    $('authStatus').textContent = 'Checking session…';
    if(await pingEmbeddedSession()){ await refreshBillingStatus(); runScan(); return; }
  }
  const shouldCheckBilling = embedded || location.pathname.startsWith('/app') || params.has('shop');
  if(shouldCheckBilling && await refreshBillingStatus()){ runScan(); return; }
  if(embedded) setTimeout(async () => {
    if(authenticatedShop) return;
    if(await pingEmbeddedSession()){ await refreshBillingStatus(); runScan(); return; }
    if(authenticatedShop) return;
    $('authStatus').innerHTML = ico('globe', 'ico-xs') + 'Public storefront';
    $('shopHint').textContent = 'Session unavailable. Reopen in Shopify Admin to check private barcodes.';
  },1000);
});
