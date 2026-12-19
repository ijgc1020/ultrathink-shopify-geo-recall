// Standalone public page only. Parse in the tab, fetch only a fixed public snapshot.
// No local file, row text, filename, handle, code or store identifier is sent.
export const merchantCsvClient = String.raw`
const CSV_LIMIT_BYTES = 2 * 1024 * 1024;
const CSV_MAX_PRODUCTS = 25;
const CSV_MAX_VARIANTS = 10;

function* csvRows(text){
  let value = '', row = [], quoted = false, closed = false;
  if(text.includes('\0')) throw new Error('Export the products as a UTF-8 CSV file.');
  for(let i=0; i<=text.length; i++){
    const c = text[i];
    if(quoted){
      if(c === undefined) throw new Error('An unfinished quoted field was found. Export the CSV again.');
      if(c !== '"') value += c;
      else if(text[i+1] === '"'){ value += '"'; i++; }
      else { quoted=false; closed=true; }
      continue;
    }
    if(c === ',' || c === '\n' || c === '\r' || c === undefined){
      if(row.length >= 512) throw new Error('This CSV has too many columns. Export just the product fields.');
      row.push(value.trim());
      closed = false;
      value = '';
      if(c !== ','){
        if(row.some(Boolean)) yield row;
        if(c === '\r' && text[i+1] === '\n') i++;
        row = [];
      }
    }else if(c === '"' && !value && !closed) quoted=true;
    else if(closed || c === '"') throw new Error('Unexpected quote in the CSV. Export the file again.');
    else value+=c;
  }
}

function parseMerchantProducts(text){
  const rows = csvRows(text.replace(/^\uFEFF/,''));
  const headers = rows.next().value?.map(x => x.toLowerCase()) || [];
  function column(...names){
    const indexes = headers.flatMap((h,i) => names.includes(h) ? [i] : []);
    if(indexes.length > 1) throw new Error('Duplicate product columns. Use an original Shopify export.');
    return indexes[0] ?? -1;
  }
  const handle = column('handle','url handle'), title = column('title'), vendor = column('vendor');
  const barcode = column('barcode','variant barcode'), sku = column('sku','variant sku');
  if(title < 0 || handle < 0) throw new Error('Choose a Shopify products CSV with Title and Handle or URL handle columns.');
  const groups = new Map();
  let record = 1, omitted = 0, invalidCodes = 0;
  for(const row of rows){
    record++;
    if(row.length !== headers.length || !row[handle]) throw new Error('Check the columns and handle in CSV record ' + record + '.');
    const key = row[handle];
    if(!groups.has(key)){
      if(groups.size === CSV_MAX_PRODUCTS){ omitted++; continue; }
      if(!row[title]) throw new Error('Missing product title in CSV record ' + record + '.');
      groups.set(key,{id:record, title:row[title], vendor:row[vendor] || '', variants:[]});
    }
    const product = groups.get(key);
    if(row[title] && row[title] !== product.title) throw new Error('Conflicting titles for the same handle in CSV record ' + record + '.');
    if(row[vendor] && product.vendor && row[vendor] !== product.vendor) throw new Error('Conflicting vendors for the same handle in CSV record ' + record + '.');
    if(!product.vendor && row[vendor]) product.vendor = row[vendor];
    if(!row[barcode] && !row[sku]) continue;
    const rawBarcode = (row[barcode] || '').replace(/^'(?=\d)/, '');
    const code = csvMatcher.numericIdentifier(rawBarcode);
    const skuCode = csvMatcher.numericIdentifier(row[sku]);
    if(rawBarcode && !code) invalidCodes++;
    if(!code && !skuCode) continue;
    if(product.variants.length === CSV_MAX_VARIANTS){ omitted++; continue; }
    product.variants.push({barcode:code, sku:skuCode});
  }
  if(!groups.size) throw new Error('No products found. Choose a Shopify product export with data rows.');
  return {products:[...groups.values()], omitted, invalidCodes};
}

function csvReview({products,omitted,invalidCodes}, {records,sources}){
  if(!Array.isArray(records) || !records.length || !Array.isArray(sources)) throw new Error('No usable recall notices are available. Try again later.');
  const reasons = {barcode:'Barcode match', sku:'Numeric SKU overlap', brand:'Brand overlap'};
  const alerts = csvMatcher.matchCatalogRecalls(products,records).map(match => ({
    ...match, product_title:'CSV record ' + match.product_id, match_reason:reasons[match.match_kind],
  }));
  const coded = products.filter(p => p.variants.some(v => v.barcode)).length;
  const coverage = {
    recall_sources:sources, products_with_barcodes:coded, global_recalls_checked:records.length,
  };
  const limited = omitted ? note('Partial CSV sample','Records outside the sample limits: ' + omitted + '. Use a smaller export to check those rows.','caution') : '';
  const invalid = invalidCodes ? note('Check barcode formatting','Unrecognized barcodes excluded: ' + invalidCodes + '. Preserve leading zeros in the original Shopify export.','caution') : '';
  return '<div class="report"><div class="bar report-top"><h2>Local CSV review</h2>'
    + '<button class="btn btn-sm" type="button" onclick="clearLocalReport()">Clear review</button></div>'
    + '<p>' + products.length + (products.length === 1 ? ' product' : ' products') + ' · ' + coded + ' with a barcode · '
    + records.length + (records.length === 1 ? ' sampled notice' : ' sampled notices') + '</p>'
    + '<p class="small">Record numbers include the header as record 1. Matches refer to the first record for each product. No store was queried.</p>'
    + limited + invalid + renderCoverage(coverage,alerts) + '</div>';
}
function clearLocalReport(){
  if(isScanning) return;
  $('out').innerHTML = '';
  $('intro').hidden = Boolean(authenticatedShop);
  $('chooseCsv').focus();
}
function openLocalCsv(){
  if(isScanning) return;
  $('csvReview').open = true;
  $('chooseCsv').focus();
}
async function checkLocalCsv(input){
  const file = input.files?.[0];
  input.value = '';
  if(!file || isScanning) return;
  if($('toast')) $('toast').classList.remove('show');
  const out = $('out');
  currentReport = null;
  lastLlms = '';
  setScanBusy(true);
  $('scanBtn').innerHTML = ico('spinner','ico spin') + 'Reviewing CSV…';
  out.innerHTML = '<div class="skel-wrap" role="status">Reading the CSV on this device…</div>';
  try{
    if(!file.size || file.size > CSV_LIMIT_BYTES) throw new Error('Choose a nonempty Shopify CSV up to 2 MB.');
    let text;
    try{ text = new TextDecoder('utf-8',{fatal:true}).decode(await file.arrayBuffer()); }
    catch{ throw new Error('Could not read the CSV. Choose an original UTF-8 Shopify export.'); }
    const sample = parseMerchantProducts(text);
    const response = await fetch('/api/recall-snapshot',{
      credentials:'omit', redirect:'error', referrerPolicy:'no-referrer', signal:AbortSignal.timeout(12000),
    });
    if(!response.ok) throw new Error('Recall notices are unavailable. Try again later.');
    out.innerHTML = csvReview(sample,await response.json());
    $('intro').hidden = true;
  }catch(error){
    const message = error.name === 'Error' ? error.message : 'Could not load recall notices. Check your connection and retry.';
    out.innerHTML = note('CSV review unavailable',message,'problem');
  }finally{
    setScanBusy(false);
    out.focus?.({preventScroll:true});
    out.querySelector?.('.report-top')?.scrollIntoView({block:'nearest'});
  }
}
`;
