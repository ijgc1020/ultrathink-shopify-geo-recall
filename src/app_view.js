import { createRecallMatcher } from './recall_matcher.js';
import { merchantCsvClient } from './merchant_csv.js';
import { DEFAULT_APP_HANDLE, buildScanReport } from './recall_geo.js';
import { appStyle } from './app_style.js';
import { appClient } from './app_client.js';

function safeInlineJson(value) {
  return JSON.stringify(value).replace(/</g, '\\u003c');
}

const UI_ICON_PATHS = {
  arrow: '<path d="M4 12h15m-6-6 6 6-6 6"/>',
  shield: '<path d="M12 2.75 19.5 5.8v5.6c0 4.8-3.2 8.5-7.5 9.85-4.3-1.35-7.5-5.05-7.5-9.85V5.8L12 2.75Z"/><path d="m9.25 12.1 2 2 3.75-4"/>',
  scan: '<path d="M3.75 7.5V5.75a2 2 0 0 1 2-2H7.5"/><path d="M16.5 3.75h1.75a2 2 0 0 1 2 2V7.5"/><path d="M20.25 16.5v1.75a2 2 0 0 1-2 2H16.5"/><path d="M7.5 20.25H5.75a2 2 0 0 1-2-2V16.5"/><path d="M7.5 12h9"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8"/><path d="M3.6 15h16.8"/><path d="M12 3a13.5 13.5 0 0 1 0 18"/><path d="M12 3a13.5 13.5 0 0 0 0 18"/>',
  check: '<path d="m5 12.5 4.25 4.25L19 7"/>',
  checkCircle: '<circle cx="12" cy="12" r="9"/><path d="m8.75 12.25 2.25 2.25 4.5-4.75"/>',
  alertTriangle: '<path d="M10.3 3.9 2.7 17.2a1.9 1.9 0 0 0 1.65 2.85h15.3a1.9 1.9 0 0 0 1.65-2.85L13.7 3.9a1.9 1.9 0 0 0-3.4 0Z"/><path d="M12 9.25v4"/><path d="M12 16.5h.01"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
  download: '<path d="M12 3.75v11.5"/><path d="m7.75 11.25 4.25 4.25 4.25-4.25"/><path d="M4.5 19.25h15"/>',
  external: '<path d="M14 4.5h5.5V10"/><path d="M10 14 19.5 4.5"/><path d="M18.5 14v4a1.5 1.5 0 0 1-1.5 1.5H6A1.5 1.5 0 0 1 4.5 18V7A1.5 1.5 0 0 1 6 5.5h4"/>',
  lock: '<rect x="5" y="11" width="14" height="9.5" rx="2"/><path d="M8.25 11V7.75a3.75 3.75 0 0 1 7.5 0V11"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5"/><path d="M12 8h.01"/>',
  spinner: '<path d="M12 3a9 9 0 1 1-6.36 2.64"/>',
};

const SVG_SPRITE = '<svg hidden aria-hidden="true">'
  + Object.entries(UI_ICON_PATHS).map(([id, body]) => `<symbol id="i-${id}" viewBox="0 0 24 24">${body}</symbol>`).join('')
  + '</svg>';

function uiIcon(name, cls = 'ico') {
  return `<svg class="${cls}" aria-hidden="true"><use href="#i-${name}"/></svg>`;
}

function labelArt() {
  // A folded carton with a die-cut label. Decorative bars carry no merchant identifier.
  const widths = [2,1,2,1,4,2,1,2,2,3,1,4,1,2,1,1,3,1,2,3,2,2,1,2,1,3,2,4,1,2,1,1,2,1,3,1,3,1,2,1,1,2,1,1,3,2,1,1,2,3,1,3,2];
  let x = 0;
  const bars = widths.map((width, i) => {
    const start = x;
    x += width;
    return i % 2 ? '' : `M${start} 0h${width}v31h-${width}Z`;
  }).join('');
  return `<svg class="art" width="268" height="216" viewBox="0 0 268 216" fill="none" aria-hidden="true">`
    + `<g class="plate" stroke-width="1.4" stroke-linejoin="round">`
    + `<path d="M40 59 111 21 229 48 158 87Z" fill="#4a5c55" stroke="#88a497"/>`
    + `<path d="M158 87 229 48 229 149 158 190Z" fill="#1b2924" stroke="#5b7569"/>`
    + `<path d="M40 59 158 87 158 190 40 159Z" fill="#283a33" stroke="#749383"/>`
    + `<path d="M101 74 171 35M74 41 191 68 191 169" stroke="#192820" stroke-width="2"/>`
    + `<path d="M61 48 177 76 177 107 190 96 195 98 200 94 206 90 206 61 89 33Z" fill="#9adbc0"/>`
    + `<path d="M177 76 177 107 190 96 195 98 200 94 206 90 206 61Z" fill="#56a687"/>`
    + `<g transform="matrix(1,.248,0,1,48,79)">`
    + `<rect width="102" height="67" rx="4" fill="#cdf7e4"/>`
    + `<path fill="#152e24" transform="translate(8,9) scale(.85,1)" d="${bars}"/>`
    + `<path d="M8 49h55M8 55h37" stroke="#567c6b" stroke-width="3"/>`
    + `<path d="m81 51 4 4 8-9" stroke="#1b6142" stroke-width="3"/>`
    + `</g>`
    + `<path d="M208 135v-16l-5 8m5-8 5 3m-11 20 13-8" stroke="#89a695" stroke-width="2"/>`
    + `</g>`
    + `<path d="M20 92V72h18m116 25h19v20M20 129v20h18m116 25h19v-20" stroke="#79edbc" stroke-width="2.5"/>`
    + `<path class="beam" d="m10 100 164 40 77-43" stroke="#53e9a7" stroke-width="3"/>`
    + `</svg>`;
}

function sampleScan() {
  const products = ['Trail flask', 'Enamel cup', 'Canvas tote', 'Camp mug'].map((title, i) => ({
    id: 'demo-' + i, title, handle: title.toLowerCase().replace(' ', '-'), vendor: 'North Trail',
    variants: [{ barcode: i === 3 ? '' : '1234567' + i, available: true, price: '20' }], currency: 'USD',
  }));
  const records = [{
    source: 'FR_RAPPELCONSO', brand: '', gtin: '12345670', product: 'Trail flask, blue cap',
    reference: 'Sample 01', official_url: '',
  }, { source: 'US_CPSC', gtin: '88888888' }];
  const sources = [['FR_RAPPELCONSO','RappelConso'],['US_CPSC','CPSC']].map(([source,name]) => ({
    source, name, notices: 1, with_barcodes: 1, available: true,
  }));
  return { ...buildScanReport({
    domain: 'north-trail.example', products, catalogSource: 'demo', records, sources, llms: 'missing', ucp: 'found',
  }), scanned_at: null, sample: true };
}

function trimScript(src) {
  return src.split('\n').map((line) => line.trim()).filter(Boolean).join('\n');
}

const LABEL_ART = labelArt();
const DEMO_JSON = safeInlineJson(sampleScan());
const CSV_SCRIPT = trimScript(`const csvMatcher = (${createRecallMatcher.toString()})();\n${merchantCsvClient}`);
const APP_CLIENT = trimScript(appClient);

const csvPanel = `
      <details id="csvReview">
        <summary>Check a Shopify CSV on this device</summary>
        <div>
          <p>Choose a UTF-8 product export with Title and Handle or URL handle columns. Include vendor, barcode and SKU for better matching.</p>
          <p class="small">Your file stays in this tab. We download a public sample of recall notices to compare the first 25 products and up to 10 coded variants each. No store login required.</p>
          <input type="file" accept=".csv,text/csv" hidden id="localProducts" onchange="checkLocalCsv(this)" />
          <button type="button" class="btn btn-sm" id="chooseCsv" onclick="document.getElementById('localProducts').click()">Choose CSV and check locally · 2 MB max</button>
        </div>
      </details>`;

export function renderAppHtml(clientId, defaultShop, pricingUrl, appHandle, includeAppBridge = true, noindex = false) {
  const safeAppHandle = String(appHandle || DEFAULT_APP_HANDLE).trim().replace(/[^a-z0-9-]/gi, '') || DEFAULT_APP_HANDLE;
  const escAttr = (v) => String(v || '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const safeClientId = escAttr(clientId);
  const safeDefaultShop = escAttr(defaultShop);
  const safePricingHref = escAttr(pricingUrl);
  const listingUrl = `https://apps.shopify.com/${safeAppHandle}`;
  const safeListingHref = escAttr(listingUrl);
  const isPublicStandalone = !includeAppBridge;
  const heroInstallCta = isPublicStandalone
    ? `\n        <div class="row hero-actions" id="heroInstallCta"><a id="installHeroBtn" class="btn primary" href="${safeListingHref}" target="_blank" rel="noopener noreferrer">${uiIcon('shield')}Install Free on Shopify App Store ${uiIcon('external','ico-xs')}</a><a class="btn" href="#scanForm">${uiIcon('scan')}Free public catalog scan</a></div>`
    : '';
  const planActionHref = isPublicStandalone ? safeListingHref : safePricingHref;
  const planLinkAttrs = isPublicStandalone ? 'target="_blank" rel="noopener noreferrer"' : 'target="_top"';
  const planSummaryText = isPublicStandalone
    ? 'Install free from the Shopify App Store. Plans and trials are managed in Shopify Admin after install.'
    : 'Shopify handles plan changes and billing.';
  const managePlansLabel = isPublicStandalone ? 'Install on Shopify App Store' : 'Manage plan in Shopify';
  const chooseFreeLabel = isPublicStandalone ? 'Install Free Starter' : 'Switch / Downgrade to Free';
  const chooseProLabel = isPublicStandalone ? 'Install &amp; Start 7-day Pro Trial · $14/mo' : 'Upgrade to Pro · $14/mo';
  const directInstallRow = isPublicStandalone
    ? `\n      <div class="row billing-direct" id="directInstallRow"><span>Have a <code>.myshopify.com</code> domain?</span><button type="button" class="link" id="directInstallBtn" onclick="openInstallDialog()">Install directly via Shopify OAuth ${uiIcon('arrow','ico-xs')}</button></div>`
    : '';
  const dialogTitle = isPublicStandalone ? 'Install on your Shopify store' : 'Choose your Shopify store';
  const dialogHelp = isPublicStandalone
    ? 'Enter your <code>.myshopify.com</code> domain to start Shopify OAuth installation, or install directly from the Shopify App Store.'
    : 'Enter the original Shopify domain for the store where you installed this app. You’ll review plans in Shopify Admin.';
  const dialogSubmitLabel = isPublicStandalone ? 'Install via Shopify' : 'Open plans';
  const dialogAlt = isPublicStandalone
    ? `\n  <div class="dialog-alt"><a class="link" href="${safeListingHref}" target="_blank" rel="noopener noreferrer">Or install from the Shopify App Store ${uiIcon('external','ico-xs')}</a></div>`
    : '';
  const appBridgeTag = includeAppBridge ? '\n  <script src="https://cdn.shopify.com/shopifycloud/app-bridge.js"></script>' : '';
  const seoMeta = noindex
    ? '\n  <meta name="robots" content="noindex, nofollow" />'
    : [
      '\n  <link rel="canonical" href="https://app.eurocompliancestudio.com/" />',
      '  <meta property="og:type" content="website" />',
      '  <meta property="og:site_name" content="Ultrathink Labs" />',
      '  <meta property="og:title" content="GEO &amp; Recall Shield for Shopify · Ultrathink Labs" />',
      '  <meta property="og:description" content="Check Shopify product data against a sample of French and US recall notices. Review product listings and download an llms.txt draft." />',
      '  <meta property="og:url" content="https://app.eurocompliancestudio.com/" />',
      '  <meta name="twitter:card" content="summary" />',
      '  <meta name="twitter:title" content="GEO &amp; Recall Shield for Shopify · Ultrathink Labs" />',
      '  <meta name="twitter:description" content="Check Shopify product data against a sample of French and US recall notices. Review product listings and download an llms.txt draft." />',
    ].join('\n');
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover" />
  <meta name="shopify-api-key" content="${safeClientId}" />${appBridgeTag}
  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%23101615'/%3E%3Cpath d='M16 5.5 25 9.2v6.6c0 5.4-3.8 9.6-9 10.7-5.2-1.1-9-5.3-9-10.7V9.2L16 5.5z' fill='none' stroke='%236ce2b4' stroke-width='2.2'/%3E%3Cpath d='m12.3 16.2 2.5 2.5 5-5.2' fill='none' stroke='white' stroke-width='2.2'/%3E%3C/svg%3E" />
  <title>GEO &amp; Recall Shield for Shopify · Ultrathink Labs</title>
  <meta name="description" content="Check Shopify product data against a sample of French and US recall notices. Review product listings and download an llms.txt draft." />${seoMeta}
  <style>${appStyle}</style>
</head>
<body>
${SVG_SPRITE}
<a class="skip" href="#main">Skip to catalog scanner</a>
<div class="wrap">
  <header class="bar header">
    <div class="brand">${uiIcon('shield','ico-lg')}Ultrathink Labs<small>Shopify</small></div>
    <div class="group"><span class="session" id="authStatus">${uiIcon('globe','ico-xs')}Public storefront</span><a href="#billingCard">Plans</a></div>
  </header>
  <main id="main">
    <div class="hero">
      <div class="hero-copy">
        <h1>GEO &amp; Recall Shield</h1>
        <p>Screen Shopify products for possible recalls, check what shopping assistants can read and build an <code>llms.txt</code> catalog.</p>${heroInstallCta}
      </div>
      ${LABEL_ART}
    </div>
    <section class="panel" aria-label="Catalog scanner">
      <form id="scanForm" class="scan" onsubmit="handleScanSubmit(event)" novalidate>
        <label for="shop">Shopify store domain</label>
        <div class="scan-controls">
          <div class="input-wrap">${uiIcon('globe')}<input id="shop" name="shop" type="text" inputmode="url" autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="your-store.myshopify.com" value="${safeDefaultShop}" required aria-describedby="shopHint shopErr" /></div>
          <button type="submit" id="scanBtn" class="btn primary">${uiIcon('scan')}Scan catalog</button>
        </div>
        <div class="hint" id="shopHint">Use your public storefront URL or <code>.myshopify.com</code> domain. Scans are read-only.</div>
        <div id="shopErr" class="err-msg" role="alert"></div>
      </form>
      <noscript>Enable JavaScript to scan a catalog.</noscript>
      <div id="intro" class="rail">
        <div class="sources">${uiIcon('shield')}<p>Up to 25 public products. We check recent notices from RappelConso in France and the US CPSC.</p></div>
        <button type="button" class="link" id="sample" onclick="showSample()">Try a sample report ${uiIcon('arrow')}</button>
      </div>
      ${includeAppBridge ? '' : csvPanel}
      <div id="out" role="region" aria-label="Catalog report" tabindex="-1"></div>
      <a hidden id="upgradeTopBtn" class="link" href="${safePricingHref}" target="_top" onclick="openManagedPricing(event)">Upgrade to Pro · $14/mo</a>
      <div id="billingMsg" class="inline-notice" role="status"></div>
    </section>
    <section class="billing" id="billingCard" aria-labelledby="billingHeading">
      <div class="bar">
        <div>
          <h2 id="billingHeading">Plans for your store</h2>
          <p class="plan-summary" id="planPill">${planSummaryText}</p>
        </div>
        <a id="managePlansLink" class="btn btn-sm" href="${planActionHref}" ${planLinkAttrs} onclick="openManagedPricing(event)">${managePlansLabel} ${uiIcon('external','ico-xs')}</a>
      </div>
      <div class="plans">
        <div class="plan" id="cardFree">
          <div class="bar"><h3>Free Starter</h3><span class="badge" id="freeBadge"></span></div>
          <div class="price">$0 <small>/ month</small></div>
          <ul>
            <li>${uiIcon('check','ico-xs')}Scan up to 25 public products at a time</li>
            <li>${uiIcon('check','ico-xs')}Review possible recall matches and data gaps</li>
            <li>${uiIcon('check','ico-xs')}Download your report and llms.txt draft</li>
          </ul>
          <a id="btnChooseFree" class="btn btn-sm" href="${planActionHref}" ${planLinkAttrs} onclick="openManagedPricing(event)">${chooseFreeLabel} ${uiIcon('external','ico-xs')}</a>
        </div>
        <div class="plan" id="cardPro">
          <div class="bar"><h3>Pro Plan</h3><span class="badge" id="proBadge">7-day free trial</span></div>
          <div class="price">$14 <small>/ month</small></div>
          <ul>
            <li>${uiIcon('check','ico-xs')}Page through Shopify Admin in batches of 50</li>
            <li>${uiIcon('check','ico-xs')}Review barcodes for up to 10 variants per product</li>
            <li>${uiIcon('check','ico-xs')}Export each batch with its own evidence and draft</li>
          </ul>
          <a id="btnChoosePro" class="btn btn-sm" href="${planActionHref}" ${planLinkAttrs} onclick="openManagedPricing(event)">${chooseProLabel} ${uiIcon('external','ico-xs')}</a>
        </div>
      </div>${directInstallRow}
    </section>
  </main>
  <footer class="bar foot">
    <span class="row">${uiIcon('lock','ico-xs')}Scans leave your storefront unchanged.</span>
    <nav class="group" aria-label="Resources">
      <a href="/walkthrough-1.7.mp4" target="_blank" rel="noopener noreferrer" aria-label="Watch sample · 37s, silent report walkthrough in a new tab">Watch sample · 37s</a>
      <a href="https://eurocompliancestudio.com/privacy" target="_blank" rel="noopener noreferrer">Privacy</a>
      <a href="https://eurocompliancestudio.com/terms" target="_blank" rel="noopener noreferrer">Terms</a>
      <a href="https://eurocompliancestudio.com/studio" target="_blank" rel="noopener noreferrer">EuroCompliance Studio</a>
    </nav>
  </footer>
</div>
<dialog id="planDialog" aria-labelledby="planTitle" aria-describedby="planHelp">
  <h2 id="planTitle">${dialogTitle}</h2>
  <p id="planHelp">${dialogHelp}</p>
  <form onsubmit="continueToPlans(event)">
    <label for="planShop">Shopify domain</label>
    <input id="planShop" type="text" inputmode="url" autocapitalize="none" autocomplete="off" spellcheck="false" placeholder="your-store.myshopify.com" required autofocus />
    <div class="bar">
      <button class="btn" type="button" onclick="document.getElementById('planDialog').close()">Cancel</button>
      <button class="btn primary" type="submit">${dialogSubmitLabel} ${uiIcon('external','ico-xs')}</button>
    </div>
  </form>${dialogAlt}
</dialog>
<div id="toast" class="toast" role="status" aria-live="polite" aria-atomic="true"></div>
<script>
const APP_HANDLE = ${safeInlineJson(safeAppHandle)};
const IS_EMBEDDED_APP = ${includeAppBridge ? 'true' : 'false'};
const SHOPIFY_APP_URL = ${safeInlineJson(listingUrl)};
let managedPricingUrl = ${safeInlineJson(pricingUrl)};
const demo = ${DEMO_JSON};
${includeAppBridge ? '' : CSV_SCRIPT + '\n'}${APP_CLIENT}
</script>
</body></html>`;
}
