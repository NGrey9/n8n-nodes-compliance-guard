# `@veristack/n8n-nodes-compliance-guard`

**Production n8n Community Nodes for AI Agent Zero-Leak PII/Secret Firewalls, Germany `01/01/2027` XRechnung 3.0.2 / EN 16931 E-Invoicing, and EU Cyber Resilience Act (CRA) Article 14 SBOM Triage.**

- **Documentation & Workflow Portal:** [https://ngrey9.github.io/n8n-nodes-compliance-guard/](https://ngrey9.github.io/n8n-nodes-compliance-guard/)
- **Source Repository:** [https://github.com/NGrey9/n8n-nodes-compliance-guard](https://github.com/NGrey9/n8n-nodes-compliance-guard)
- **Zero External Runtime Dependencies:** Pure TypeScript compiled to Node.js CommonJS (`node:crypto` only) — fast installs, zero supply-chain bloat, and compliant with n8n Verified Community Nodes packaging guidelines.
- **AI Agent Tool Ready (`usableAsTool: true`):** Every node declares `usableAsTool: true` so n8n AI Agents can invoke redaction, EN 16931 e-invoice validation, and EU CRA SBOM gates directly as deterministic tools.
- **Built for EU / DACH Automation Agencies & Engineering Teams:** Ready for Germany's mandatory B2B E-Rechnung (*Wachstumschancengesetz* `01/01/2027`) and EU CRA Article 14 (effective `11/09/2026`).

> **Compliance & Legal Disclaimer:** These nodes are automated technical validation, redaction, and compliance preparation tools ONLY. They do **not** submit filings to ENISA, national CSIRTs, or tax authorities, and do **not** constitute legal or tax advice. Qualified human personnel remain responsible for reviewing generated documents and completing statutory submissions.

---

## Installation in n8n

### Option A: n8n GUI (Community Nodes)
1. Open your n8n instance and navigate to **Settings -> Community Nodes**.
2. Click **Install a community node**.
3. Enter `@veristack/n8n-nodes-compliance-guard`, accept the community node notice, and click **Install**.

### Option B: Self-Hosted / Docker (`npm`)
```bash
npm install @veristack/n8n-nodes-compliance-guard
```
Restart your n8n instance so the loader registers all 3 nodes declared in `package.json -> n8n.nodes`.

### Option C: Use Inside n8n AI Agents
All 3 nodes set `usableAsTool: true`. Attach any node directly to an n8n **AI Agent** tool port to give LLM workflows deterministic PII redaction, cent-exact XRechnung generation/validation, or CRA SBOM deadline triage.

---

## Included n8n Nodes

| Node | n8n Type ID | AI Tool | Primary Use Case & Key Outputs |
| :--- | :--- | :---: | :--- |
| **Zero-Leak Redactor** | `@veristack/n8n-nodes-compliance-guard.zeroLeakRedactor` | `usableAsTool: true` | Redacts API keys, JWTs, Bearer/Basic headers, PEM private keys, DB URLs, Luhn credit cards, Mod-97 IBANs, emails, phones, nested encoded URLs, and stringified JSON. Emits `redacted`, `blocked`, `riskLevel`, `redactionManifest`, and SHA-256 `auditHash`. |
| **EN 16931 E-Invoice** | `@veristack/n8n-nodes-compliance-guard.en16931EInvoice` | `usableAsTool: true` | **Generate:** XRechnung 3.0.2 & EN 16931 CII XML (`380` Invoice / `381` Credit Note) with `BigInt` cent-exact arithmetic, KoSIT Leitweg-ID Mod 97-10, and EU VAT categories (`S`, `AE`, `K`, `E`, `G`). **Validate:** XXE-hardened raw XML parser reporting `BR-DE-*`, `BR-CO-10..18`, and `€0.01` total tamper (`BR-CO-15`). |
| **EU CRA SBOM Gate** | `@veristack/n8n-nodes-compliance-guard.craSbomGate` | `usableAsTool: true` | Evaluates CycloneDX 1.6/1.5 JSON SBOMs against CVE/CISA KEV advisories and OpenVEX v0.2.0 attestations. Computes **24h / 72h / 14d** ENISA deadlines and outputs `gateVerdict` (`PASS \| WARN \| BLOCK`), ENISA Early Warning Markdown draft, `alertPayload`, and SHA-256 `auditHash`. |

### 1. `ZeroLeakRedactor` — AI Agent PII & Secret Firewall
Place immediately **before** OpenAI, Anthropic, Gemini, or HTTP Request nodes in n8n to prevent prompt/payload data leaks:
- **Secrets & Tokens:** API keys (`sk-`, `sk-proj-`, `sk-ant-`, `sk_live_`, `whsec_`), GitHub tokens (`ghp_`, `github_pat_`), Slack tokens (`xoxb-`), Google API keys (`AIza`), AWS keys (`AKIA`/`ASIA`), JWTs, `Bearer`/`Basic` headers, PEM private keys, and DB connection strings with embedded passwords.
- **Payment & Banking:** Luhn (ISO/IEC 7812) + IIN-verified credit card numbers (zero false positives on Unix timestamps/IDs) and ISO 13616 Mod-97 verified IBANs.
- **PII:** Email addresses, EU/DACH/international phone numbers, and sensitive object keys with optional deterministic pseudonymization (`[REDACTED:EMAIL:a1b2c3d4]`) and allowlist keys.
- **Recursive Nested URLs & Stringified JSON:** Sanitizes URL userinfo, sensitive query keys, OAuth hash fragments (`#access_token=...`), single- and double-percent-encoded redirect URLs, and JSON strings embedded inside prompts.
- **Tamper-Evident Audit Output:** Emits `redactionManifest`, deterministic SHA-256 `auditHash` (never hashing raw secrets), `riskLevel` (`CLEAN | LOW | HIGH | CRITICAL`), and optional `failOnSecret: true` hard-block before downstream LLM/HTTP calls.

### 2. `En16931EInvoice` — Germany 2027 XRechnung 3.0.2 & EN 16931 CII Node
Two operations built on **exact `BigInt` minor-unit (cent) arithmetic** (zero IEEE-754 floating-point drift):
- **`Generate XRechnung 3.0.2 CII XML`:** Generates strict UN/CEFACT CII D16B XML for **Invoice (`380`)** and **Credit Note (`381`)** (with preceding invoice reference `BT-25`/`BT-26`), KoSIT **Leitweg-ID ISO 7064 Mod 97-10**, SEPA **IBAN Mod-97**, and EU **Reverse Charge (`AE`)** / Intra-Community (`K`) / Standard (`S`) / Exempt (`E`) / Export (`G`) VAT breakdowns.
- **`Validate EN 16931 XML`:** XXE-hardened raw XML parser (unconditionally blocks `<!DOCTYPE`/`<!ENTITY` and excessive nesting bombs) returning structured rule violations (`BR-DE-1`, `BR-DE-2`, `BR-DE-3`, `BR-DE-8`, `BR-DE-15`, `BR-DE-19`, `BR-DE-21`, `BR-CO-10..BR-CO-18`, **`BR-CO-15`**, `BR-AE-02/05/10`, `PEPPOL-EN16931-R010/R020`) — detects even a **€0.01 (1-cent) total tamper** for instant `IF`-node routing.

### 3. `CraSbomGate` — EU CRA Article 14 CycloneDX 1.6 & OpenVEX Triage Node
Automates pre-release and post-release vulnerability triage under **Regulation (EU) 2024/2847 (CRA) Article 14**:
- Validates **CycloneDX 1.6** (and `1.5`) JSON SBOMs across `npm`, `cargo`, `pypi`, `maven`, `golang`, `nuget`, and `generic` PURLs.
- Matches external vulnerability / CISA KEV advisory feeds plus optional embedded CycloneDX `vulnerabilities[]`.
- Filters verified **OpenVEX v0.2.0** `not_affected` and `fixed` statements, enforcing valid OpenVEX justifications (`component_not_present`, `vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path`, `vulnerable_code_cannot_be_controlled_by_adversary`, `inline_mitigations_already_exist`) or `impact_statement` by default.
- Computes deterministic ENISA statutory deadlines (**24h Early Warning**, **72h Vulnerability Notification**, **14d Final Report**) with optional `evaluationTimestamp` & `defaultDetectedAt` overrides.
- Emits `gateVerdict: PASS | WARN | BLOCK`, an ENISA Early Warning Markdown draft, Slack/Linear/Jira-ready `alertPayload`, and a deterministic SHA-256 `auditHash`.

---

## Ready-to-Import n8n Workflows (`workflows/`)

Import any JSON file directly via **n8n -> Workflows -> Import from File** (also downloadable directly from the [GitHub Pages Portal](https://ngrey9.github.io/n8n-nodes-compliance-guard/#workflows)):

| Workflow File | Community Node Used | Pipeline Summary |
| :--- | :--- | :--- |
| [`workflows/01-ai-agent-zero-leak-firewall.json`](./workflows/01-ai-agent-zero-leak-firewall.json) | `zeroLeakRedactor` | `Webhook` -> `Zero-Leak Redactor` -> `IF Critical Secret?` -> `403 Secret Blocked` or `Forward Sanitized Prompt to LLM` -> `200 Result` |
| [`workflows/02-germany-2027-xrechnung-auto-triage.json`](./workflows/02-germany-2027-xrechnung-auto-triage.json) | `en16931EInvoice` | `ERP Webhook` -> `Generate XRechnung 3.0.2 XML` -> `Validate EN 16931 XML` -> `IF Valid?` -> `200 Archive` or `422 BR-DE/BR-CO-15 Remediation` |
| [`workflows/03-eu-cra-24h-enisa-alert-pipeline.json`](./workflows/03-eu-cra-24h-enisa-alert-pipeline.json) | `craSbomGate` | `SBOM Webhook` -> `EU CRA SBOM Gate` -> `Switch (BLOCK / WARN / PASS)` -> `Slack 24h ENISA Escalation (423)` / `Linear-Jira Triage (202)` / `Audit Receipt (200)` |

---

## Local Development & Verification

Requires **Node.js `>= 20.0.0`** (CI verified on **Node.js 24** on both `ubuntu-latest` and `windows-latest`):

```bash
npm ci
npm run typecheck
npm run build
npm test
npm pack --dry-run
```

Tests run natively with `node --test` against a lightweight `n8n-workflow`-compatible `IExecuteFunctions` harness — no heavy n8n runtime download required in CI.

---

## Open Core, Agency Pro & VeriStack B2B Integration

| Tier | Scope | Pricing | Access |
| :--- | :--- | :--- | :--- |
| **MIT Free Core** | All 3 n8n Community Nodes (`ZeroLeakRedactor`, `En16931EInvoice`, `CraSbomGate`), 3 starter workflows, full TypeScript source, commercial use allowed | **`$0` (MIT)** | `npm` / GitHub |
| **Agency Pro Pack** | Extended DACH multi-client n8n workflow packs, custom DLP rule libraries, multi-ERP XRechnung mapping templates, and priority updates (billed via Polar.sh Merchant of Record) | **`$49/year` flat** | [Request Agency Pro](https://ngrey9.github.io/veristack-studio/#contact) |
| **VeriStack B2B Consulting** | Custom n8n compliance pipelines (DATEV / PEPPOL / XRechnung 2027 rollout, private AI Agent DLP governance, EU CRA Article 14 CI/CD + ENISA triage ops) | **`$1,500–$15,000` fixed-scope** | [Book B2B Scoping](https://ngrey9.github.io/veristack-studio/#contact) |

- **Studio Contact Portal:** [https://ngrey9.github.io/veristack-studio/#contact](https://ngrey9.github.io/veristack-studio/#contact)
- **Direct Maintainer Email:** [nguyennhanqng123@gmail.com](mailto:nguyennhanqng123@gmail.com)

---

## Governance, Security & Contributing

- **Security Policy:** See [SECURITY.md](./SECURITY.md) for private vulnerability reporting and security invariants.
- **Contributing Guide:** See [CONTRIBUTING.md](./CONTRIBUTING.md) for engineering invariants and PR verification steps.
- **Changelog:** See [CHANGELOG.md](./CHANGELOG.md) for release history.

## Engineering Transparency & License

- **AI-Assisted Engineering Disclosure:** Parts of the implementation, test vectors, and documentation were developed with AI coding assistance under human architectural review and verified via strict TypeScript typechecking, deterministic unit/adversarial tests, and manual audit.
- **License:** MIT License — Copyright © 2026 Nguyen Thanh Nhan / VeriStack Studio. See [LICENSE](./LICENSE).
