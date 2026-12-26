import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { CraGateResult } from '../src/core/cra-sbom';
import { CraSbomGate } from '../src/nodes/CraSbomGate/CraSbomGate.node';
import { NodeOperationError } from '../src/types/n8n';
import { executeNodeWithMock } from './mock-n8n-harness';

function buildSampleCycloneDx16Sbom() {
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: 'urn:uuid:11111111-2222-4333-8444-555555555555',
    version: 1,
    metadata: {
      component: {
        type: 'application',
        name: 'veristack-iot-gateway',
        version: '2.4.0',
        purl: 'pkg:generic/veristack-iot-gateway@2.4.0',
      },
    },
    components: [
      {
        type: 'library',
        'bom-ref': 'comp-lodash',
        name: 'lodash',
        version: '4.17.20',
        purl: 'pkg:npm/lodash@4.17.20',
      },
      {
        type: 'library',
        'bom-ref': 'comp-jinja2',
        name: 'Jinja2',
        version: '3.1.3',
        purl: 'pkg:pypi/Jinja2@3.1.3',
      },
      {
        type: 'library',
        'bom-ref': 'comp-semver',
        name: 'semver',
        version: '7.5.1',
        purl: 'pkg:npm/semver@7.5.1',
      },
    ],
  };
}

describe('CraSbomGate — EU CRA Article 14 CycloneDX 1.6 & OpenVEX Node', () => {
  it('computes exact deterministic 24h / 72h / 14d ENISA deadlines and emits BLOCK for actively exploited KEV finding', async () => {
    const node = new CraSbomGate();
    assert.equal(node.description.usableAsTool, true);

    const sbom = buildSampleCycloneDx16Sbom();
    const advisories = [
      {
        id: 'GHSA-35jh-r3h4-6jhm',
        cve: 'CVE-2021-23337',
        ecosystem: 'npm',
        packageName: 'lodash',
        introduced: '0.0.0',
        fixed: '4.17.21',
        severity: 'HIGH',
        activelyExploited: true,
        cisaKev: true,
        detectedAt: '2026-12-26T00:00:00.000Z',
        summary: 'Command injection in lodash template (<4.17.21) — CISA KEV',
      },
    ];

    const outputs = await executeNodeWithMock(node, [{ json: {} }], {
      sbomJson: sbom,
      advisoriesJson: advisories,
      openVexJson: null,
      blockOnSeverities: ['CRITICAL'],
      failOnBlock: false,
      options: {
        evaluationTimestamp: '2026-12-26T04:00:00.000Z',
        manufacturerName: 'VeriStack Devices GmbH',
        csirtMemberState: 'DE',
      },
    });

    assert.equal(outputs.length, 1);
    const res = outputs[0]!.json as unknown as CraGateResult;
    assert.equal(res.gateVerdict, 'BLOCK');
    assert.equal(res.enisa24hActionRequired, true);
    assert.equal(res.counts.totalComponents, 3);
    assert.equal(res.counts.activeFindings, 1);
    assert.equal(res.counts.activelyExploitedActive, 1);
    assert.equal(res.counts.suppressedByOpenVex, 0);

    // Exact deterministic SLA timestamps
    assert.equal(res.earliestDeadlines.earlyWarning24h, '2026-12-27T00:00:00.000Z');
    assert.equal(res.earliestDeadlines.vulnerabilityNotification72h, '2026-12-29T00:00:00.000Z');
    assert.equal(res.earliestDeadlines.finalReport14d, '2027-01-09T00:00:00.000Z');
    assert.equal(res.earliestDeadlines.earliestRemainingSeconds, 20 * 3600);
    assert.equal(res.earliestDeadlines.earliestCountdown, '20h 0m remaining');
    assert.equal(res.earliestDeadlines.urgency, 'ACTIVE_24H_WINDOW');

    // Legal disclaimer & Slack alert payload verification
    assert.equal(res.enisaEarlyWarningDraft.humanSubmissionRequired, true);
    assert.match(res.enisaEarlyWarningDraft.legalDisclaimer, /ENISA Single Reporting Platform/);
    assert.match(res.alertPayload.slackText, /\[CRA BLOCK\]/);
    assert.match(res.auditHash, /^[a-f0-9]{64}$/);
  });

  it('detects BREACHED_24H SLA when evaluationTimestamp exceeds 24 hours past detection', async () => {
    const node = new CraSbomGate();
    const outputs = await executeNodeWithMock(node, [{ json: {} }], {
      sbomJson: buildSampleCycloneDx16Sbom(),
      advisoriesJson: [
        {
          id: 'PYSEC-2024-48',
          cve: 'CVE-2024-34064',
          ecosystem: 'pypi',
          packageName: 'jinja2', // tests PEP-503 case-insensitive normalization vs "Jinja2"
          introduced: '0.0.0',
          fixed: '3.1.4',
          severity: 'HIGH',
          activelyExploited: true,
          cisaKev: true,
        },
      ],
      options: {
        defaultDetectedAt: '2026-12-25T00:00:00.000Z',
        evaluationTimestamp: '2026-12-26T02:30:00.000Z', // 26h 30m after detection -> 2h 30m overdue!
      },
    });

    const res = outputs[0]!.json as unknown as CraGateResult;
    assert.equal(res.gateVerdict, 'BLOCK');
    assert.equal(res.earliestDeadlines.urgency, 'BREACHED_24H');
    assert.equal(res.earliestDeadlines.earliestRemainingSeconds, -9000);
    assert.equal(res.earliestDeadlines.earliestCountdown, 'OVERDUE by 2h 30m');
  });

  it('filters verified OpenVEX v0.2.0 not_affected statements and flips verdict from BLOCK to PASS', async () => {
    const node = new CraSbomGate();
    const openVexDoc = {
      '@context': 'https://openvex.dev/ns/v0.2.0',
      '@id': 'https://veristack.test/vex/2026-001',
      author: 'VeriStack Security Team',
      timestamp: '2026-12-26T01:00:00.000Z',
      version: 1,
      statements: [
        {
          vulnerability: { name: 'CVE-2021-23337' },
          products: [{ '@id': 'pkg:npm/lodash@4.17.20' }],
          status: 'not_affected',
          justification: 'vulnerable_code_not_in_execute_path',
          impact_statement: 'lodash.template is never imported or invoked anywhere in firmware bundle.',
        },
      ],
    };

    const outputs = await executeNodeWithMock(node, [{ json: {} }], {
      sbomJson: buildSampleCycloneDx16Sbom(),
      advisoriesJson: [
        {
          id: 'GHSA-35jh-r3h4-6jhm',
          cve: 'CVE-2021-23337',
          ecosystem: 'npm',
          packageName: 'lodash',
          introduced: '0.0.0',
          fixed: '4.17.21',
          severity: 'HIGH',
          activelyExploited: true,
          cisaKev: true,
          detectedAt: '2026-12-26T00:00:00.000Z',
        },
      ],
      openVexJson: openVexDoc,
      options: {
        evaluationTimestamp: '2026-12-26T04:00:00.000Z',
        requireVexJustification: true,
      },
    });

    const res = outputs[0]!.json as unknown as CraGateResult;
    assert.equal(res.gateVerdict, 'PASS');
    assert.equal(res.enisa24hActionRequired, false);
    assert.equal(res.counts.activeFindings, 0);
    assert.equal(res.counts.suppressedByOpenVex, 1);
    assert.equal(res.suppressedFindings[0]!.openVexStatus, 'not_affected');
    assert.equal(res.suppressedFindings[0]!.openVexJustification, 'vulnerable_code_not_in_execute_path');
    assert.equal(res.suppressedFindings[0]!.sla.urgency, 'MITIGATED');
  });

  it('rejects unjustified OpenVEX not_affected when requireVexJustification=true and emits WARN for non-KEV advisory', async () => {
    const node = new CraSbomGate();

    // 1. Unjustified OpenVEX statement must NOT suppress a KEV vulnerability
    const unjustifiedOut = await executeNodeWithMock(node, [{ json: {} }], {
      sbomJson: buildSampleCycloneDx16Sbom(),
      advisoriesJson: [
        {
          id: 'GHSA-35jh-r3h4-6jhm',
          cve: 'CVE-2021-23337',
          ecosystem: 'npm',
          packageName: 'lodash',
          introduced: '0.0.0',
          fixed: '4.17.21',
          severity: 'HIGH',
          activelyExploited: true,
          cisaKev: true,
        },
      ],
      openVexJson: {
        '@context': 'https://openvex.dev/ns/v0.2.0',
        statements: [
          {
            vulnerability: { name: 'CVE-2021-23337' },
            products: [{ '@id': 'pkg:npm/lodash@4.17.20' }],
            status: 'not_affected',
          },
        ],
      },
      options: {
        evaluationTimestamp: '2026-12-26T04:00:00.000Z',
        requireVexJustification: true,
      },
    });
    const unjustifiedRes = unjustifiedOut[0]!.json as unknown as CraGateResult;
    assert.equal(unjustifiedRes.gateVerdict, 'BLOCK');
    assert.equal(unjustifiedRes.counts.activeFindings, 1);
    assert.ok(unjustifiedRes.warnings.some((w) => w.includes('lacks a valid OpenVEX v0.2.0 justification')));

    // 2. Non-KEV MEDIUM/HIGH advisory (when only CRITICAL blocks) -> WARN
    const warnOut = await executeNodeWithMock(node, [{ json: {} }], {
      sbomJson: buildSampleCycloneDx16Sbom(),
      advisoriesJson: [
        {
          id: 'GHSA-c2qf-rxjj-qqgw',
          cve: 'CVE-2022-25883',
          ecosystem: 'npm',
          packageName: 'semver',
          introduced: '0.0.0',
          fixed: '7.5.2',
          severity: 'HIGH',
          activelyExploited: false,
          cisaKev: false,
        },
      ],
      blockOnSeverities: ['CRITICAL'],
      options: {
        evaluationTimestamp: '2026-12-26T04:00:00.000Z',
      },
    });
    const warnRes = warnOut[0]!.json as unknown as CraGateResult;
    assert.equal(warnRes.gateVerdict, 'WARN');
    assert.equal(warnRes.enisa24hActionRequired, false);
    assert.equal(warnRes.counts.activeFindings, 1);
  });

  it('evaluates embedded CycloneDX 1.6 vulnerabilities[] and throws NodeOperationError when failOnBlock=true', async () => {
    const node = new CraSbomGate();
    const sbomWithEmbedded = {
      ...buildSampleCycloneDx16Sbom(),
      vulnerabilities: [
        {
          id: 'CVE-2026-99999',
          description: 'Critical embedded vulnerability',
          ratings: [{ severity: 'critical' }],
          properties: [{ name: 'cisa:kev', value: 'true' }],
          affects: [{ ref: 'comp-lodash' }],
        },
      ],
    };

    await assert.rejects(
      () =>
        executeNodeWithMock(node, [{ json: {} }], {
          sbomJson: sbomWithEmbedded,
          advisoriesJson: [],
          failOnBlock: true,
          options: {
            evaluationTimestamp: '2026-12-26T04:00:00.000Z',
          },
        }),
      (err: unknown) => {
        assert.ok(err instanceof NodeOperationError);
        assert.match(err.message, /CraSbomGate BLOCKED release/);
        return true;
      },
    );
  });

  it('flags CRITICAL_UNDER_6H urgency, handles OpenVEX fixed status, and enforces strict CycloneDX format', async () => {
    const node = new CraSbomGate();
    // 21h after detection -> 3h left (<6h critical window)
    const under6h = await executeNodeWithMock(node, [{ json: {} }], {
      sbomJson: buildSampleCycloneDx16Sbom(),
      advisoriesJson: [
        {
          id: 'GHSA-35jh-r3h4-6jhm',
          cve: 'CVE-2021-23337',
          ecosystem: 'npm',
          packageName: 'lodash',
          fixed: '4.17.21',
          severity: 'HIGH',
          activelyExploited: true,
          cisaKev: true,
          detectedAt: '2026-12-26T00:00:00.000Z',
        },
      ],
      options: {
        evaluationTimestamp: '2026-12-26T21:00:00.000Z',
      },
    });
    const res6h = under6h[0]!.json as unknown as CraGateResult;
    assert.equal(res6h.earliestDeadlines.urgency, 'CRITICAL_UNDER_6H');
    assert.equal(res6h.earliestDeadlines.earliestCountdown, '3h 0m remaining');

    // Invalid SBOM format fails gracefully with continueOnFail=true
    const badSbomOut = await executeNodeWithMock(
      node,
      [{ json: {} }],
      { sbomJson: { bomFormat: 'SPDX', specVersion: '2.3', components: [] } },
      { continueOnFail: true },
    );
    assert.equal(badSbomOut[0]!.json.gateVerdict, 'BLOCK');
    assert.match(String(badSbomOut[0]!.json.error), /Expected "CycloneDX"/);
  });
});
