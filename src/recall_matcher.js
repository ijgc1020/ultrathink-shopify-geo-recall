/** The same self-contained matcher runs on the Worker and in the merchant's tab.
 * Keep it independent of module bindings. app_view serializes this factory as inline JS.
 */
export function createRecallMatcher() {
  const IGNORED_BRANDS = new Set(['sans marque', 'none', 'unknown', 'generic', 'no brand', 'non renseigne']);
  return {
    normalizeBrand(value) {
      return String(value ?? '').normalize('NFKD').replace(/\p{M}/gu, '').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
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
      const notices = (recalls || []).map((record) => ({
        record, brand: this.usableBrand(record.brand), codes: this.identifiers((Array.isArray(record.gtins) && record.gtins.length) ? record.gtins : [record.gtin]),
      }));
      const matches = [];
      for (const [index, product] of (products || []).entries()) {
        const variants = product.variants || [];
        const barcodes = new Set(this.identifiers(variants.map((variant) => variant.barcode)).map((code) => code.padStart(14, '0')));
        const skus = new Set(this.identifiers(variants.map((variant) => variant.sku)));
        const title = ' ' + this.normalizeBrand(product.title) + ' ';
        const vendor = this.normalizeBrand(product.vendor);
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
    },
  };
}
