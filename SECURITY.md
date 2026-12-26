# Security Policy

## Supported Versions

Security patches are actively maintained for the current `1.x` release line of `@veristack/n8n-nodes-compliance-guard`:

| Version | Supported |
| :--- | :---: |
| `1.0.x` | Yes |
| `< 1.0.0` | No |

## Reporting a Vulnerability

Please **do not** disclose security vulnerabilities publicly in GitHub Issues, Discussions, or Pull Requests before coordinated triage is complete.

Report vulnerabilities privately through either channel:

1. **GitHub Private Vulnerability Reporting (Preferred):**
   [https://github.com/NGrey9/n8n-nodes-compliance-guard/security/advisories/new](https://github.com/NGrey9/n8n-nodes-compliance-guard/security/advisories/new)
2. **Direct Maintainer Security Email:**
   `nguyennhanqng123@gmail.com` (subject prefix: `[n8n-nodes-compliance-guard Security]`)

Please include:
- Affected component (`src/core/redactor.ts`, `src/core/xml-parser.ts`, `src/core/en16931.ts`, `src/core/cra-sbom.ts`, `src/nodes/`, `workflows/`, or `docs/`) and version/commit SHA.
- Minimal reproduction steps, synthetic test input (never send live production secrets or customer PII), and observed vs. expected output.
- Potential security impact (e.g., redaction bypass, ReDoS on custom/built-in patterns, XML entity/depth bypass, arithmetic drift in EN 16931 totals, OpenVEX justification bypass, or DOM injection in `docs/`).

## Response & Remediation SLA

We follow coordinated vulnerability disclosure practices aligned with OpenSSF guidelines:

- **Initial Acknowledgement:** Within **48 hours** of report receipt.
- **Triage & Severity Classification:** Within **5 business days**, with reproducibility confirmation and remediation plan.
- **Critical / Actively Exploited Issues:** Prioritized for emergency patch and advisory guidance within **24–72 hours**.
- **Standard Coordinated Disclosure Window:** **90 calendar days** from initial report, or earlier upon mutual agreement once a verified fix and regression test are published.
- **Credit:** Reporters are credited in `CHANGELOG.md` and GitHub Security Advisories unless anonymity is requested.

## Security Architecture & Automated Invariants

`@veristack/n8n-nodes-compliance-guard` enforces the following security properties, backed by automated unit and adversarial tests in `tests/`:

- **Zero External Runtime Dependencies (`package.json`):** Only Node.js built-in `node:crypto` is imported at runtime, eliminating third-party transitive supply-chain risk inside self-hosted and cloud n8n instances.
- **Zero-Leak Redaction & Non-Reversible Audit Hashing (`src/core/redactor.ts`):** Raw secret values are never written to `redactionManifest` or directly hashed into `auditHash`. Recursive URL decoding neutralizes single- and double-percent-encoded nested credentials, query secrets, and OAuth hash fragments (`#id_token`, `#access_token`), as well as stringified JSON inside prompts.
- **XXE & XML Bomb Hardening (`src/core/xml-parser.ts`, `src/core/en16931.ts`):** The raw EN 16931 XML validator unconditionally rejects `<!DOCTYPE` and `<!ENTITY` declarations (`XML_XXE_PROHIBITED`) and bounds element nesting depth (`XML_MAX_DEPTH`) and document size. All monetary calculations use exact `BigInt` minor-unit arithmetic.
- **Strict OpenVEX Justification Enforcement (`src/core/cra-sbom.ts`):** By default (`requireVexJustification: true`), `not_affected` OpenVEX statements without a spec-valid justification or `impact_statement` cannot suppress active CVE or CISA KEV findings.
- **Static DOM-Safe Documentation Portal (`docs/`):** The GitHub Pages documentation portal uses zero external CDNs, zero inline event handlers, zero inline `style=` attributes, and zero raw HTML injection sinks.
