# MarTech Stack Intelligence & Tracking Gap Auditor

Audit B2B and e-commerce MarTech stacks, first-party server-side tracking (sGTM / Zaraz), and live analytics bugs at scale. Built for **performance agencies, GA4/sGTM consultants, and Clay/RevOps teams** who want to qualify accounts by *proven technical gaps* before spending credits on contact enrichment.

> **Important positioning note:** This Actor is a **MarTech intelligence & tracking gap auditor**, not a bulk personal email database. It is designed to sit upstream of Apollo, Prospeo, or Clay — audit 1,000 domains for a few dollars, isolate the accounts with broken GA4/Consent Mode or active ad spend, and enrich decision-maker emails only for high-intent targets.

---

## Why Use This Instead of Static Tech Scanners?

Most technographic scrapers only grep static HTML — missing consent-gated tags, GTM-injected pixels, and first-party server-side endpoints. This Actor combines **HTTP + GTM container unpacking + Playwright XHR/Fetch runtime inspection + OSINT** into one structured audit per domain:

* **4-Tier Evidence Verification:** Every detected tool is tagged with exact proof and confidence tier:
  1. `RUNTIME_NETWORK_VERIFIED` — live Playwright network/XHR hit or `Set-Cookie`
  2. `CONFIGURED_IN_GTM` — extracted directly from unpacked `gtm.js` containers
  3. `DETECTED_IN_HTML` / `DETECTED_IN_DNS` — static markup or DNS TXT/SPF/DKIM records
  4. `allowlisted_in_csp` — explicitly labeled as unverified CSP header allowlist only
* **First-Party sGTM & Proxy Detection:** Intercepts browser XHR/Fetch traffic to catch custom first-party tracking endpoints (e.g., `/api/collect`, `/metrics/gtag/js`, `/metrics/gs/ccm/collect`, Cloudflare Zaraz) that standard scanners miss.
* **Actionable Tracking Gap Diagnostics:** Automatically flags proven and suspected attribution issues:
  * `DUPLICATE_GA4_TRACKING` (runtime duplicate `/g/collect` firing or dual HTML+GTM config)
  * `GA4_CONSENT_GATED_OR_SILENT` (GA4 configured in code/GTM with zero `/g/collect` hits after render)
  * `EU_CONSENT_MODE_V2_GAP` (Google Ads active in EEA/UK without observable `gcs`/`gcd` parameters)
  * `ADS_ACTIVE_NO_SERVER_SIDE_TRACKING`
  * `HIGH_AOV_BNPL_GAP` & `HIGH_VOLUME_NO_RETURNS_PORTAL`
* **3 Independent Scoring Axes:** Separates `account_potential_score`, `evidence_confidence_score`, and `sales_readiness_score` — and sets all numeric scores to `null` on `SCAN_FAILED` (WAF/timeout/DNS) so blocked sites never pollute your CRM.
* **Commercial & OSINT Signals:** Verifies 30-day **Google Ads Transparency** activity, **ATS hiring** (Greenhouse, Lever, Workable, SmartRecruiters, Ashby, Personio), **KYB legal entities** (GLEIF LEI & EU VIES), DMARC/email security gateways (Proofpoint, Mimecast, IronPort), and agency partner routing (`PARTNER_PIPELINE`).
* **Compliance-by-Design (EU / DACH / US):** Automatically detects jurisdiction (`EU_EEA_GDPR`, `UK_GDPR`, `US_CAN_SPAM`, `UA_PDP`), enforces programmatic cold-email blocks for DE/AT **§7 UWG** & statutory Impressum disclosures, and excludes `Do Not Contact` inboxes (`support@`, `legal@`, `press@`) from `best_email`.

---

## Real Audit Examples

| Domain | Key Finding | Verification Tier | Ready-to-Use Angle |
| :--- | :--- | :--- | :--- |
| `webflow.com` | Duplicate GA4 firing (`G-ZVKWSS7ZRF`) + CMO identified | `RUNTIME_NETWORK_VERIFIED` | Share exact XHR trace to fix double-counted conversions |
| `clickup.com` | 1st-party sGTM proxy (`clickup.com/metrics/gtag/js`) + VP of Marketing | `RUNTIME_NETWORK_VERIFIED_SGTM` | Benchmark CAPI event match quality & deduplication |
| `mytheresa.com` | Google Ads active in EEA without `gcs`/`gcd` signals + GLEIF KYB | `EU_CONSENT_MODE_V2_GAP` | EEA Consent Mode v2 conversion modeling audit (LinkedIn-only via §7 UWG) |
| `glossier.com` | 1st-party sGTM (`www.glossier.com/api/collect`) + Klaviyo + Optimizely | `RUNTIME_NETWORK_VERIFIED_SGTM` | Server-side attribution & multi-market setup review |
| `promodo.ua` | Digital agency detected + Head of Analytics identified | `PARTNER_PIPELINE` | Route to white-label sGTM / agency partnership sequence |

---

## Ideal Workflow (Clay / n8n / Make)

1. **Source domains** from Store Leads, BuiltWith, Apollo, or your own ICP list.
2. **Run this Actor** in batch mode (or call it per-row in **Standby HTTP API** mode) with `scanMode: "full_audit"`.
3. **Filter high-intent accounts:**
   * `status` in `["success", "partial_success"]`
   * `primary_sales_gap != null` or `ads_active_last_30d == true`
   * `sales_readiness_status != "SCAN_FAILED"`
4. **Enrich & launch:** Send only qualified domains to your contact waterfall (Apollo / Prospeo / LinkedIn) and inject `sales_hook` directly into your outbound sequence — respecting `outreach_compliance_block` for DACH/EU accounts.

---

## Input Configuration

```json
{
  "domains": [
    "webflow.com",
    "monday.com",
    "untuckit.com",
    "patagonia.com",
    "rothys.com"
  ],
  "scanMode": "full_audit",
  "outputView": "full_audit",
  "scanContactPages": true,
  "unpackGtmContainers": true,
  "defaultPhoneRegion": "US",
  "maxConcurrency": 10,
  "maxBrowserConcurrency": 2,
  "proxyConfiguration": {
    "useApifyProxy": true
  }
}
