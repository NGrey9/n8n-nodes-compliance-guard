# Contributing to `@veristack/n8n-nodes-compliance-guard`

Thank you for helping improve **`@veristack/n8n-nodes-compliance-guard`**, an open-source MIT n8n Community Nodes package by **Nguyen Thanh Nhan / VeriStack Studio** covering AI Agent PII/Secret redaction, Germany 2027 XRechnung 3.0.2 / EN 16931 e-invoicing, and EU CRA Article 14 SBOM / OpenVEX triage.

## Prerequisites

- **Node.js `>= 20.0.0`** (CI tests on **Node.js 24**)
- **npm**
- **Git**

## Core Engineering Invariants

1. **Zero External Runtime Dependencies:** Never add entries to `dependencies` in `package.json`. Runtime code in `src/` must rely solely on Node.js built-ins (such as `node:crypto`) so the package stays lightweight, auditable, and compatible with n8n Verified Community Nodes rules.
2. **n8n Community Node Compatibility:** Every node must declare `usableAsTool: true`, ship a valid local `file:*.svg` icon and `*.node.json` codex file copied into `dist/nodes/` by `scripts/copy-assets.mjs`, and preserve clean `continueOnFail()` handling.
3. **Zero-Leak & Synthetic Test Hygiene:** Never commit real credentials, API tokens, private keys, or live customer PII in code, workflows, or tests. Construct synthetic test vectors dynamically at runtime in `tests/` so secret scanners and push-protection checks remain 100% clean.
4. **Exact `BigInt` Arithmetic & XXE Hardening (`src/core/en16931.ts`, `src/core/xml-parser.ts`):** Never introduce floating-point accumulation for EN 16931 monetary totals (`BT-106`..`BT-115`), and never relax `<!DOCTYPE`/`<!ENTITY` or XML depth protections.
5. **Workflow & Docs Synchronization:** Whenever node parameter names, options, or workflow JSON templates in `workflows/` change, keep `docs/workflows/` byte-identical and verify every workflow against compiled `INodeTypeDescription` schemas.
6. **Static Zero-CDN Portal Hygiene (`docs/`):** Never add external CDN links, inline `on*` attributes, inline `style=` attributes, or raw HTML DOM sinks to `docs/`.
7. **AI-Assisted Contributions:** AI-assisted pull requests are welcome provided the contributor reviews every line, verifies compliance rules against official EN 16931 / KoSIT / CycloneDX / OpenVEX specifications, passes all local checks, and discloses material AI assistance in the PR description.

## Local Verification Workflow

Before opening a pull request, run the full verification pipeline locally:

```bash
# 1. Install devDependencies from lockfile
npm ci

# 2. Strict TypeScript typechecking
npm run typecheck

# 3. Compile CommonJS dist/ + copy node SVG/codex assets
npm run build

# 4. Run all unit, adversarial, workflow, packaging & hygiene tests
npm test

# 5. Verify exact npm publish payload (must exclude .test-dist/, src/, tests/, docs/)
npm pack --dry-run
```

## Pull Request Process

1. Fork `https://github.com/NGrey9/n8n-nodes-compliance-guard` and create a focused branch from `main`.
2. Keep commits clean, atomic, and free of untracked build outputs (`dist/`, `.test-dist/`, `*.tgz`).
3. Confirm GitHub Actions CI passes on both `ubuntu-latest` and `windows-latest`.
4. Update `README.md`, `docs/`, and `CHANGELOG.md` when adding or changing node options, validation rules, or workflows.

## Licensing

By contributing to `@veristack/n8n-nodes-compliance-guard`, you agree that your contributions will be licensed under the [MIT License](./LICENSE).

## Security Issues

If you discover a security vulnerability, please follow [SECURITY.md](./SECURITY.md) rather than opening a public GitHub issue.
