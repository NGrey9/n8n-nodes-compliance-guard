import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { INodeType } from '../src/types/n8n';

const PKG_ROOT = path.resolve(__dirname, '..', '..');

interface N8nWorkflowNode {
  id: string;
  name: string;
  type: string;
  typeVersion: number;
  position: [number, number];
  parameters: Record<string, unknown>;
}

interface N8nWorkflowConnectionTarget {
  node: string;
  type: string;
  index: number;
}

interface N8nWorkflowFile {
  name: string;
  nodes: N8nWorkflowNode[];
  connections: Record<string, { main?: N8nWorkflowConnectionTarget[][] }>;
  active: boolean;
  settings: { executionOrder?: string };
}

function walkFiles(dir: string, out: string[] = []): string[] {
  const skip = new Set(['node_modules', 'dist', '.test-dist', '.git']);
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (skip.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, out);
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

describe('n8n Community Node Packaging, Workflow Schema & Security Hygiene', () => {
  it('validates package.json n8n manifest, zero runtime deps, compiled dist/ CommonJS nodes, SVGs, codex, and usableAsTool', () => {
    const pkgPath = path.join(PKG_ROOT, 'package.json');
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as {
      name: string;
      license: string;
      keywords: string[];
      dependencies?: Record<string, string>;
      n8n: { n8nNodesApiVersion: number; nodes: string[] };
    };

    assert.equal(pkg.name, '@veristack/n8n-nodes-compliance-guard');
    assert.equal(pkg.license, 'MIT');
    assert.ok(pkg.keywords.includes('n8n-community-node-package'));
    assert.equal(pkg.n8n.n8nNodesApiVersion, 1);
    assert.equal(pkg.n8n.nodes.length, 3);
    assert.equal(Object.keys(pkg.dependencies ?? {}).length, 0, 'Community node package must have zero runtime deps');

    const registeredNames: string[] = [];

    for (const relNodePath of pkg.n8n.nodes) {
      const absNodePath = path.join(PKG_ROOT, relNodePath);
      assert.equal(fs.existsSync(absNodePath), true, `Missing compiled node file: ${relNodePath}`);

      const stem = path.basename(absNodePath, '.node.js');
      // eslint-disable-next-line @typescript-eslint/no-var-requires
      const mod = require(absNodePath) as Record<string, new () => INodeType>;
      const NodeCtor = mod[stem];
      assert.equal(typeof NodeCtor, 'function', `Expected named export "${stem}" in ${relNodePath}`);

      const instance = new NodeCtor!();
      const desc = instance.description;
      assert.ok(desc.displayName.length > 0);
      assert.ok(desc.name.length > 0);
      assert.equal(desc.usableAsTool, true, `${stem} must declare usableAsTool: true for n8n AI Agents`);
      assert.deepEqual(desc.inputs, ['main']);
      assert.deepEqual(desc.outputs, ['main']);
      assert.ok(Array.isArray(desc.properties) && desc.properties.length >= 3);
      assert.equal(typeof instance.execute, 'function');

      // Check SVG icon exists alongside compiled .node.js
      assert.equal(typeof desc.icon, 'string');
      assert.ok((desc.icon as string).startsWith('file:'), `${stem} icon must use file: SVG reference`);
      const iconFile = (desc.icon as string).slice('file:'.length);
      const absIconPath = path.join(path.dirname(absNodePath), iconFile);
      assert.equal(fs.existsSync(absIconPath), true, `Missing dist SVG icon: ${absIconPath}`);
      const svgContent = fs.readFileSync(absIconPath, 'utf8');
      assert.match(svgContent, /^<svg[\s\S]*<\/svg>\s*$/);

      // Check .node.json codex exists alongside compiled .node.js
      const codexPath = path.join(path.dirname(absNodePath), `${stem}.node.json`);
      assert.equal(fs.existsSync(codexPath), true, `Missing dist codex file: ${codexPath}`);
      const codex = JSON.parse(fs.readFileSync(codexPath, 'utf8')) as { node: string };
      assert.equal(codex.node, `@veristack/n8n-nodes-compliance-guard.${desc.name}`);

      registeredNames.push(`@veristack/n8n-nodes-compliance-guard.${desc.name}`);
    }

    assert.deepEqual(registeredNames.sort(), [
      '@veristack/n8n-nodes-compliance-guard.craSbomGate',
      '@veristack/n8n-nodes-compliance-guard.en16931EInvoice',
      '@veristack/n8n-nodes-compliance-guard.zeroLeakRedactor',
    ]);
  });

  it('validates schema, node integrity, and connection graph of all 3 importable n8n workflows', () => {
    const expectedWorkflows: Array<{ file: string; requiredNodeType: string }> = [
      {
        file: '01-ai-agent-zero-leak-firewall.json',
        requiredNodeType: '@veristack/n8n-nodes-compliance-guard.zeroLeakRedactor',
      },
      {
        file: '02-germany-2027-xrechnung-auto-triage.json',
        requiredNodeType: '@veristack/n8n-nodes-compliance-guard.en16931EInvoice',
      },
      {
        file: '03-eu-cra-24h-enisa-alert-pipeline.json',
        requiredNodeType: '@veristack/n8n-nodes-compliance-guard.craSbomGate',
      },
    ];

    for (const spec of expectedWorkflows) {
      const wfPath = path.join(PKG_ROOT, 'workflows', spec.file);
      assert.equal(fs.existsSync(wfPath), true, `Missing workflow file: ${spec.file}`);
      const wf = JSON.parse(fs.readFileSync(wfPath, 'utf8')) as N8nWorkflowFile;

      assert.ok(typeof wf.name === 'string' && wf.name.length > 5);
      assert.equal(wf.active, false);
      assert.equal(wf.settings?.executionOrder, 'v1');
      assert.ok(Array.isArray(wf.nodes) && wf.nodes.length >= 4);

      const ids = new Set<string>();
      const names = new Set<string>();
      let hasRequiredCommunityNode = false;

      for (const n of wf.nodes) {
        assert.ok(typeof n.id === 'string' && n.id.length > 0);
        assert.ok(!ids.has(n.id), `Duplicate node id ${n.id} in ${spec.file}`);
        ids.add(n.id);

        assert.ok(typeof n.name === 'string' && n.name.length > 0);
        assert.ok(!names.has(n.name), `Duplicate node name ${n.name} in ${spec.file}`);
        names.add(n.name);

        assert.ok(Array.isArray(n.position) && n.position.length === 2);
        assert.equal(typeof n.typeVersion, 'number');
        if (n.type === spec.requiredNodeType) {
          hasRequiredCommunityNode = true;
        }
      }

      assert.equal(
        hasRequiredCommunityNode,
        true,
        `${spec.file} must include community node ${spec.requiredNodeType}`,
      );

      // Verify every connection source and target refers to an existing node in wf.nodes
      const connKeys = Object.keys(wf.connections);
      assert.ok(connKeys.length >= 3, `${spec.file} must define workflow connections`);
      for (const srcName of connKeys) {
        assert.ok(names.has(srcName), `Connection source "${srcName}" missing in ${spec.file}`);
        const branches = wf.connections[srcName]?.main ?? [];
        for (const branch of branches) {
          for (const target of branch) {
            assert.ok(names.has(target.node), `Connection target "${target.node}" missing in ${spec.file}`);
            assert.equal(target.type, 'main');
          }
        }
      }
    }
  });

  it('passes zero-secret push-protection scan, zero placeholder scan, zero local path leaks, and honest VeriStack branding', () => {
    const files = walkFiles(PKG_ROOT);
    assert.ok(files.length >= 20);

    // Construct sensitive patterns dynamically so the test file itself never contains literal secrets or forbidden strings
    const forbiddenTokens = [
      { label: 'Internal workspace name', value: ['Make', 'Money', 'v2'].join('') },
      { label: 'Windows user path', value: ['C:', '\\', 'Users'].join('') },
      { label: 'Local projects path', value: ['d:', '\\', 'projects'].join('') },
      { label: 'Internal tracks path', value: ['tra', 'cks/'].join('') },
      { label: 'Unresolved template placeholder', value: ['YO', 'UR_'].join('') },
    ];
    const secretMatchers: Array<{ label: string; re: RegExp }> = [
      { label: 'Stripe Live Key', re: new RegExp(['sk', '_live_[0-9A-Za-z]{16,}'].join('')) },
      { label: 'GitHub PAT', re: new RegExp(['gh', '[pousr]_[A-Za-z0-9]{20,}'].join('')) },
      { label: 'GitHub Fine PAT', re: new RegExp(['github', '_pat_[A-Za-z0-9_]{22,}'].join('')) },
      { label: 'Slack Token', re: new RegExp(['xox', '[baprs]-[0-9]{10,}-[A-Za-z0-9-]{10,}'].join('')) },
      { label: 'Google API Key', re: new RegExp(['AI', 'za[0-9A-Za-z_-]{35}'].join('')) },
      { label: 'AWS Key', re: new RegExp(['AK', 'IA[0-9A-Z]{16}'].join('')) },
      { label: 'PEM Header', re: new RegExp(['-----BEGIN ', 'RSA PRIVATE KEY-----'].join('')) },
    ];
    const placeholderMatchers: Array<{ label: string; re: RegExp }> = [
      { label: 'Unfinished task marker', re: new RegExp(`\\b${['TO', 'DO'].join('')}\\b`) },
      { label: 'Unfinished fix marker', re: new RegExp(`\\b${['FIX', 'ME'].join('')}\\b`) },
      { label: 'Unresolved placeholder marker', re: new RegExp(`\\b${['T', 'BD'].join('')}\\b`) },
      { label: 'Fake Polar URL', re: /https?:\/\/(?:buy\.|checkout\.)?polar\.sh\//i },
    ];

    for (const file of files) {
      const rel = path.relative(PKG_ROOT, file);
      const content = fs.readFileSync(file, 'utf8');

      for (const token of forbiddenTokens) {
        assert.equal(
          content.toLowerCase().includes(token.value.toLowerCase()),
          false,
          `${token.label} leaked in ${rel}`,
        );
      }

      for (const check of secretMatchers) {
        assert.equal(
          check.re.test(content),
          false,
          `Potential push-protection secret (${check.label}) detected in ${rel}`,
        );
      }

      for (const ph of placeholderMatchers) {
        assert.equal(
          ph.re.test(content),
          false,
          `Disallowed placeholder (${ph.label}) detected in ${rel}`,
        );
      }
    }

    // Verify OpenSSF governance files, package.json URLs, LICENSE & README compliance details
    const requiredRootFiles = [
      'LICENSE',
      'README.md',
      'SECURITY.md',
      'CONTRIBUTING.md',
      'CHANGELOG.md',
      '.gitignore',
      path.join('.github', 'workflows', 'ci.yml'),
    ];
    for (const reqFile of requiredRootFiles) {
      assert.equal(fs.existsSync(path.join(PKG_ROOT, reqFile)), true, `Missing required governance file: ${reqFile}`);
    }

    const pkg = JSON.parse(fs.readFileSync(path.join(PKG_ROOT, 'package.json'), 'utf8')) as {
      homepage: string;
      repository: { url: string };
      bugs: { url: string };
    };
    assert.equal(pkg.homepage, 'https://ngrey9.github.io/n8n-nodes-compliance-guard/');
    assert.equal(pkg.repository.url, 'https://github.com/NGrey9/n8n-nodes-compliance-guard.git');
    assert.equal(pkg.bugs.url, 'https://github.com/NGrey9/n8n-nodes-compliance-guard/issues');

    const license = fs.readFileSync(path.join(PKG_ROOT, 'LICENSE'), 'utf8');
    assert.match(license, /MIT License/);
    assert.match(license, /2026 Nguyen Thanh Nhan \/ VeriStack Studio/);

    const readme = fs.readFileSync(path.join(PKG_ROOT, 'README.md'), 'utf8');
    assert.match(readme, /https:\/\/ngrey9\.github\.io\/veristack-studio\/#contact/);
    assert.match(readme, /\$49\/year/);
    assert.match(readme, /\$1,500–\$15,000/);
    assert.match(readme, /AI-Assisted Engineering Disclosure/);
  });

  it('validates GitHub Pages static portal (docs/), workflow download sync, zero CDN & zero DOM sinks', () => {
    const docsDir = path.join(PKG_ROOT, 'docs');
    const nojekyllPath = path.join(docsDir, '.nojekyll');
    assert.equal(fs.existsSync(nojekyllPath), true, 'Missing docs/.nojekyll');
    assert.equal(fs.statSync(nojekyllPath).size, 0, 'docs/.nojekyll must be 0 bytes');

    const requiredDocsFiles = [
      'index.html',
      'privacy.html',
      'terms.html',
      'styles.css',
      'app.js',
      'favicon.svg',
      path.join('assets', 'zeroLeakRedactor.svg'),
      path.join('assets', 'en16931EInvoice.svg'),
      path.join('assets', 'craSbomGate.svg'),
    ];
    for (const rel of requiredDocsFiles) {
      assert.equal(fs.existsSync(path.join(docsDir, rel)), true, `Missing docs asset: docs/${rel}`);
    }

    // Verify all 3 workflow JSON downloads in docs/workflows/ are byte-identical to workflows/
    const workflowFiles = [
      '01-ai-agent-zero-leak-firewall.json',
      '02-germany-2027-xrechnung-auto-triage.json',
      '03-eu-cra-24h-enisa-alert-pipeline.json',
    ];
    for (const wf of workflowFiles) {
      const rootBuf = fs.readFileSync(path.join(PKG_ROOT, 'workflows', wf));
      const docsBuf = fs.readFileSync(path.join(docsDir, 'workflows', wf));
      assert.equal(Buffer.compare(rootBuf, docsBuf), 0, `docs/workflows/${wf} must stay byte-identical to workflows/${wf}`);
    }

    // Zero external CDN, zero inline style=, zero inline on* handlers, zero raw HTML sinks
    const htmlPages = ['index.html', 'privacy.html', 'terms.html'];
    for (const page of htmlPages) {
      const html = fs.readFileSync(path.join(docsDir, page), 'utf8');
      assert.equal(/\sstyle\s*=/i.test(html), false, `Inline style= attribute disallowed in docs/${page}`);
      assert.equal(/\son[a-z]+\s*=/i.test(html), false, `Inline event handler disallowed in docs/${page}`);
      assert.equal(/<script[^>]+src\s*=\s*["']https?:\/\//i.test(html), false, `External script CDN disallowed in docs/${page}`);
      assert.equal(/<link[^>]+href\s*=\s*["']https?:\/\//i.test(html), false, `External stylesheet CDN disallowed in docs/${page}`);
    }

    const appJs = fs.readFileSync(path.join(docsDir, 'app.js'), 'utf8');
    const rawSinkRe = new RegExp(`\\b(${['inner', 'HTML'].join('')}|${['outer', 'HTML'].join('')}|${['document\\.', 'write'].join('')})\\b`);
    assert.equal(rawSinkRe.test(appJs), false, 'Raw HTML DOM sink disallowed in docs/app.js');
  });
});
