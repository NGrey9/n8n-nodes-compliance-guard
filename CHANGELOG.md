# Changelog

All notable changes to **`@veristack/n8n-nodes-compliance-guard`** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-26

### Added
- **`ZeroLeakRedactor` n8n Node (`src/core/redactor.ts`, `src/nodes/ZeroLeakRedactor/`):**
  - AI Agent PII & Secret Firewall with `usableAsTool: true` supporting `entireItem`, `field`, and `expression` input modes.
  - Detects and redacts LLM/Cloud/SaaS API keys, GitHub/Slack/Google/AWS tokens, JWTs, `Bearer`/`Basic` headers, PEM private keys, DB URLs, Luhn + IIN credit cards, ISO 13616 Mod-97 IBANs, emails, EU/international phone numbers, sensitive object keys, recursively percent-encoded nested URLs, OAuth hash fragments, and stringified JSON payloads.
  - Emits `redacted`, `blocked`, `containsCriticalSecret`, `riskLevel`, `redactionManifest`, and deterministic non-reversible SHA-256 `auditHash`, with optional deterministic pseudonymization, allowlist keys, custom regex patterns, and `failOnSecret` hard-blocking.
- **`En16931EInvoice` n8n Node (`src/core/en16931.ts`, `src/core/xml-parser.ts`, `src/nodes/En16931EInvoice/`):**
  - **Generate operation:** Produces strict UN/CEFACT CII D16B XML for **XRechnung 3.0.2** and **EN 16931 CII (ZUGFeRD 2.3 / Factur-X)** covering Commercial Invoices (`380`) and Credit Notes (`381`), powered by exact `BigInt` minor-unit (cent) math, KoSIT Leitweg-ID ISO 7064 Mod 97-10 validation, SEPA IBAN Mod-97 verification, and EU VAT categories (`S`, `AE`, `K`, `E`, `G`).
  - **Validate operation:** XXE-hardened raw XML parser blocking `<!DOCTYPE`/`<!ENTITY` and excessive nesting bombs while checking German `BR-DE-*` rules, `BR-CO-10..BR-CO-18`, `BR-CO-15` (`€0.01` total tamper detection), `BR-AE-*`, and PEPPOL rules for instant n8n `IF`-node routing.
- **`CraSbomGate` n8n Node (`src/core/cra-sbom.ts`, `src/nodes/CraSbomGate/`):**
  - Evaluates CycloneDX 1.6 (and 1.5) JSON SBOMs across `npm`, `cargo`, `pypi`, `maven`, `golang`, `nuget`, and `generic` PURLs against CVE / CISA KEV advisory feeds and embedded SBOM vulnerabilities.
  - Filters OpenVEX v0.2.0 `not_affected` and `fixed` attestations with mandatory justification / `impact_statement` enforcement by default.
  - Computes deterministic EU CRA Article 14 statutory deadlines (**24h Early Warning**, **72h Vulnerability Notification**, **14d Final Report**) and emits `gateVerdict` (`PASS | WARN | BLOCK`), ENISA Early Warning Markdown draft, Slack/Linear/Jira `alertPayload`, and SHA-256 `auditHash`.
- **3 Ready-to-Import n8n Workflows (`workflows/`):**
  - `01-ai-agent-zero-leak-firewall.json`
  - `02-germany-2027-xrechnung-auto-triage.json`
  - `03-eu-cra-24h-enisa-alert-pipeline.json`
- **Packaging, CI, OpenSSF Governance & GitHub Pages Portal (`docs/`, `.github/workflows/ci.yml`):**
  - Zero external runtime dependencies, CommonJS `dist/` build with bundled SVG icons & `.node.json` codex files, and cross-platform (`ubuntu-latest` + `windows-latest`) Node.js 24 CI workflow running `typecheck`, `build`, `test`, and `npm pack --dry-run`.
  - OpenSSF governance suite (`LICENSE`, `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`).
  - Zero-CDN static GitHub Pages documentation & workflow download portal (`docs/index.html`, `docs/privacy.html`, `docs/terms.html`, `docs/styles.css`, `docs/app.js`, `docs/favicon.svg`, `docs/workflows/*.json`).
