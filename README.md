# Ultrathink GEO & Recall Shield for Shopify

Screen Shopify product catalogs against recent **France RappelConso** and **US CPSC** recall notices, audit AI-shopping data readiness, and generate a clean storefront `/llms.txt` draft — built as a zero-dependency Cloudflare Worker Shopify App.

- **Shopify App Store:** https://apps.shopify.com/ultrathink-geo-recall-shield
- **Live Standalone Scanner & Preview:** https://app.eurocompliancestudio.com/
- **Privacy Policy:** https://eurocompliancestudio.com/privacy
- **Terms of Service:** https://eurocompliancestudio.com/terms
- **Security Contact (RFC 9116):** https://app.eurocompliancestudio.com/.well-known/security.txt

## Features

- **Public Storefront Scanner (Zero Login):** Inspect up to 25 public products via `/products.json` or Shopify product sitemaps (`sitemap_products_*.xml`) and preview a sample report in one click.
- **Local In-Browser CSV Review:** Check a UTF-8 Shopify product export (up to 2 MB, first 25 products and 10 coded variants each) entirely inside the browser tab. CSV rows, handles, barcodes, and filenames never leave the device.
- **Official Recall Screening:** Normalizes and matches GTIN-8/12/13/14 barcodes, numeric SKUs, and brand names against recent **RappelConso** (`data.economie.gouv.fr`) and **US CPSC** (`saferproducts.gov`) notices with `stale-if-error` resilience and explicit unavailable/partial-coverage disclosures.
- **AI-Shopping GEO Readiness & `/llms.txt` Generator:** Scores verified storefront signals (public listings, variant barcode coverage, `/llms.txt`, and `/.well-known/ucp`) and produces a copy/download-ready `llms.txt` catalog draft.
- **Embedded Shopify Admin App (App Bridge + Managed Pricing):**
  - **Free Starter ($0/mo):** Scan up to 25 public products at a time, review possible recall matches and data gaps, and download reports and `llms.txt` drafts.
  - **Pro Plan ($14/mo, 7-day free trial via Shopify Managed Pricing):** Page through private Shopify Admin GraphQL catalogs in batches of 50 products (up to 10 variants per product) with per-batch evidence and `llms.txt` exports.

## Privacy & Security Posture

- **Read-Only Access:** Requests only `read_products,read_themes`. Scans never modify merchant storefronts, themes, or product data.
- **Zero Customer PII Stored:** Mandatory Shopify GDPR compliance webhooks (`customers/data_request`, `customers/redact`, `shop/redact`) are served on `/webhooks/compliance` with HMAC-SHA256 verification and `pii_stored: false`.
- **Hardened Transport & Auth:**
  - Constant-time SHA-256 verification for Shopify OAuth HMACs, webhook HMACs, and App Bridge HS256 session tokens (`aud`, `iss`, `dest`, `nbf`, `exp`).
  - AES-GCM sealed `HttpOnly; Secure; SameSite=None` session cookies and CSRF-protected OAuth state cookies.
  - Strict `Content-Security-Policy` (`frame-ancestors`, `object-src 'none'`, `upgrade-insecure-requests`), HSTS, `X-Content-Type-Options: nosniff`, origin-allowlisted CORS, and SSRF domain guards.

## Key Endpoints

| Path | Description |
| :--- | :--- |
| `/` | Public standalone catalog scanner, local CSV recall checker, and Shopify App Store install page |
| `/app` | Embedded Shopify Admin App Bridge application URL |
| `/api/scan` | Catalog scan API (public storefront or authenticated Shopify Admin GraphQL) |
| `/api/recall-snapshot` | Normalized recent FR RappelConso and US CPSC recall notices |
| `/api/session-check` | App Bridge Bearer JWT verification |
| `/api/billing/status`, `/api/billing/subscribe` | Shopify Managed Pricing subscription status and hosted plan picker URLs |
| `/auth`, `/auth/callback` | Shopify OAuth install initiation and HMAC + state-verified callback |
| `/webhooks/compliance` | Mandatory Shopify GDPR compliance webhook receiver |
| `/health`, `/robots.txt`, `/sitemap.xml`, `/llms.txt`, `/.well-known/ucp`, `/.well-known/security.txt` | Service health, crawl hygiene, capability discovery, and RFC 9116 security contact |

## Local Development & Testing

Requires **Node.js 22+** (zero runtime npm dependencies).

Run the offline unit, recovery, and differential fuzz test suites (no network or credentials required):

```bash
npm run test:offline
```

Run the full test suite (offline suites + HMAC, App Bridge JWT, AES-GCM cookie, GDPR webhook, Managed Pricing, CSP, and live storefront scan integration tests):

```bash
npm test
```

## License

MIT — see [LICENSE](./LICENSE).
