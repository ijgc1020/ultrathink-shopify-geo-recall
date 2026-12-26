/** The same self-contained matcher runs on the Worker and in the merchant's tab.
 * Keep it independent of module bindings. app_view serializes this factory as inline JS.
 */
export function createRecallMatcher() {
  const IGNORED_BRANDS = new Set(['sans marque', 'none', 'unknown', 'generic', 'no brand', 'non renseigne']);
  return {
    normalizeBrand(value) {
      const s = String(value ?? '');
      if (!s) return '';
      if (/^[\x20-\x7e]+$/.test(s)) return s.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
      return s.normalize('NFKD').replace(/\p{M}/gu, '').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
    },

    numericIdentifier(raw) {
      const value = String(raw ?? '').trim();
      if (!/^\d[\d -]*$/.test(value)) return '';
      const code = value.replace(/[ -]/g, '');
      return [8, 12, 13, 14].includes(code.length) && !/^0+$/.test(code) ? code : '';
    },
    identifiers(values) {
      return [...new Set(values.map(value => this.numericIdentifier(value)).filter(Boolean))];
    },

    usableBrand(value) {
      const brand = this.normalizeBrand(value);
      return brand.length >= 4 && !IGNORED_BRANDS.has(brand) ? brand : '';
    },

    matchCatalogRecalls(products, recalls) {
      const list = recalls || [];
      const byGtin14 = new Map();
      const bySku = new Map();
      const brandByToken = new Map();
      const notices = Array.from({ length: list.length });
      for (let r = 0; r < list.length; r++) {
        const record = list[r];
        const brand = this.usableBrand(record.brand);
        const codes = this.identifiers((Array.isArray(record.gtins) && record.gtins.length) ? record.gtins : [record.gtin]);
        notices[r] = { record, brand };
        for (let c = 0; c < codes.length; c++) {
          const code = codes[c];
          const gtin14 = code.padStart(14, '0');
          let gList = byGtin14.get(gtin14);
          if (!gList) { gList = []; byGtin14.set(gtin14, gList); }
          gList.push({ r, code, c });
          let sList = bySku.get(code);
          if (!sList) { sList = []; bySku.set(code, sList); }
          sList.push({ r, code, c });
        }
        if (brand) {
          const firstTok = brand.split(' ', 1)[0];
          let bList = brandByToken.get(firstTok);
          if (!bList) { bList = []; brandByToken.set(firstTok, bList); }
          bList.push(r);
        }
      }
      const matches = [];
      const rank = { barcode: 0, sku: 1, brand: 2 };
      const prods = products || [];
      for (let index = 0; index < prods.length; index++) {
        const product = prods[index];
        const variants = product.variants || [];
        const matched = new Map();
        for (let v = 0; v < variants.length; v++) {
          const bCode = this.numericIdentifier(variants[v].barcode);
          if (bCode) {
            const hits = byGtin14.get(bCode.padStart(14, '0'));
            if (hits) {
              for (let h = 0; h < hits.length; h++) {
                const { r, code, c } = hits[h];
                const prev = matched.get(r);
                if (!prev || prev.kind !== 'barcode' || c < prev.c) {
                  matched.set(r, { kind: 'barcode', reason: `GTIN Match (${code})`, c });
                }
              }
            }
          }
          const sCode = this.numericIdentifier(variants[v].sku);
          if (sCode) {
            const hits = bySku.get(sCode);
            if (hits) {
              for (let h = 0; h < hits.length; h++) {
                const { r, code, c } = hits[h];
                const prev = matched.get(r);
                if (!prev || prev.kind === 'brand' || (prev.kind === 'sku' && c < prev.c)) {
                  matched.set(r, { kind: 'sku', reason: `Numeric SKU overlap (${code})`, c });
                }
              }
            }
          }
        }
        if (brandByToken.size) {
          const normTitle = this.normalizeBrand(product.title);
          const vendor = this.normalizeBrand(product.vendor);
          const paddedTitle = ' ' + normTitle + ' ';
          const seenTokens = new Set();
          if (vendor) {
            const vt = vendor.split(' ', 1)[0];
            seenTokens.add(vt);
            const cands = brandByToken.get(vt);
            if (cands) {
              for (let c = 0; c < cands.length; c++) {
                const r = cands[c];
                if (matched.has(r)) continue;
                const { record, brand } = notices[r];
                if (vendor === brand || paddedTitle.includes(' ' + brand + ' ')) {
                  matched.set(r, { kind: 'brand', reason: `Brand overlap (${record.brand})`, c: 0 });
                }
              }
            }
          }
          if (normTitle) {
            const words = normTitle.split(' ');
            for (let w = 0; w < words.length; w++) {
              const tok = words[w];
              if (!tok || seenTokens.has(tok)) continue;
              seenTokens.add(tok);
              const cands = brandByToken.get(tok);
              if (!cands) continue;
              for (let c = 0; c < cands.length; c++) {
                const r = cands[c];
                if (matched.has(r)) continue;
                const { record, brand } = notices[r];
                if (paddedTitle.includes(' ' + brand + ' ')) {
                  matched.set(r, { kind: 'brand', reason: `Brand overlap (${record.brand})`, c: 0 });
                }
              }
            }
          }
        }
        const ordered = [...matched.keys()].sort((a, b) => a - b);
        for (let m = 0; m < ordered.length; m++) {
          const r = ordered[m];
          const hit = matched.get(r);
          const { record } = notices[r];
          matches.push({
            product_index: index, product_id: String(product.id || ''), product_title: product.title || '',
            match_kind: hit.kind, match_reason: hit.reason,
            recall_source: record.source, recall_reference: record.reference, recall_product: record.product,
            official_url: record.official_url, published: record.published || '',
          });
        }
      }
      return matches.sort((a, b) => rank[a.match_kind] - rank[b.match_kind]);
    },
  };
}
