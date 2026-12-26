import {
  AdvisoryInput,
  evaluateCraSbomGate,
  VulnerabilitySeverity,
} from '../../core/cra-sbom';
import {
  IDataObject,
  IExecuteFunctions,
  INodeExecutionData,
  INodeType,
  INodeTypeDescription,
  NodeConnectionTypes,
  NodeOperationError,
} from '../../types/n8n';

function parseOptionalJson<T>(raw: unknown, fallback: T): T {
  if (raw === undefined || raw === null || raw === '') return fallback;
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!trimmed) return fallback;
    return JSON.parse(trimmed) as T;
  }
  return raw as T;
}

export class CraSbomGate implements INodeType {
  description: INodeTypeDescription = {
    displayName: 'EU CRA SBOM Gate',
    name: 'craSbomGate',
    icon: 'file:craSbomGate.svg',
    group: ['transform'],
    version: 1,
    subtitle: 'EU CRA Article 14 — 24h / 72h / 14d Gate',
    description:
      'EU Cyber Resilience Act Article 14 CycloneDX 1.6 SBOM & OpenVEX v0.2.0 Triage Node — computes 24h/72h/14d ENISA deadlines and PASS/WARN/BLOCK verdict for Slack/Linear/Jira workflows',
    defaults: {
      name: 'EU CRA SBOM Gate',
      color: '#B91C1C',
    },
    inputs: [NodeConnectionTypes.Main],
    outputs: [NodeConnectionTypes.Main],
    usableAsTool: true,
    properties: [
      {
        displayName: 'CycloneDX 1.6 SBOM (JSON)',
        name: 'sbomJson',
        type: 'json',
        default: '={{$json.sbom}}',
        required: true,
        description: 'CycloneDX 1.6 (or 1.5) SBOM JSON object or serialized JSON string',
      },
      {
        displayName: 'Vulnerabilities / KEV Advisories (JSON Array)',
        name: 'advisoriesJson',
        type: 'json',
        default: '={{$json.advisories}}',
        description:
          'Array of vulnerability / CISA KEV advisory records matched against SBOM PURLs and versions',
      },
      {
        displayName: 'OpenVEX v0.2.0 Document or Statements (JSON)',
        name: 'openVexJson',
        type: 'json',
        default: '={{$json.openVex}}',
        description:
          'Optional OpenVEX v0.2.0 document or statements array used to filter verified not_affected / fixed findings',
      },
      {
        displayName: 'Block on Severities',
        name: 'blockOnSeverities',
        type: 'multiOptions',
        default: ['CRITICAL'],
        options: [
          { name: 'Critical', value: 'CRITICAL' },
          { name: 'High', value: 'HIGH' },
          { name: 'Medium', value: 'MEDIUM' },
          { name: 'Low', value: 'LOW' },
        ],
        description:
          'Unmitigated severities that trigger gateVerdict=BLOCK (actively exploited / CISA KEV findings always trigger BLOCK)',
      },
      {
        displayName: 'Fail Execution on BLOCK',
        name: 'failOnBlock',
        type: 'boolean',
        default: false,
        description:
          'Whether to throw an error when gateVerdict is BLOCK (leave false to route PASS/WARN/BLOCK via a Switch node to Slack/Linear/Jira)',
      },
      {
        displayName: 'Options',
        name: 'options',
        type: 'collection',
        placeholder: 'Add Option',
        default: {},
        options: [
          {
            displayName: 'Evaluation Timestamp Override (ISO-8601 UTC)',
            name: 'evaluationTimestamp',
            type: 'string',
            default: '',
            placeholder: '2026-12-26T04:00:00.000Z',
            description:
              'Deterministic UTC clock override for reproducible 24h / 72h / 14d SLA calculations and testing',
          },
          {
            displayName: 'Default Detected-At Override (ISO-8601 UTC)',
            name: 'defaultDetectedAt',
            type: 'string',
            default: '',
            placeholder: '2026-12-26T00:00:00.000Z',
            description:
              'Deterministic fallback detection timestamp when an advisory record omits detectedAt',
          },
          {
            displayName: 'Require OpenVEX Justification for not_affected',
            name: 'requireVexJustification',
            type: 'boolean',
            default: true,
            description:
              'Enforce OpenVEX v0.2.0 rule requiring a valid justification or impact_statement before suppressing a not_affected finding',
          },
          {
            displayName: 'Include Embedded CycloneDX Vulnerabilities',
            name: 'includeEmbeddedSbomVulnerabilities',
            type: 'boolean',
            default: true,
            description:
              'Also evaluate top-level vulnerabilities[] embedded directly inside the CycloneDX 1.6 SBOM',
          },
          {
            displayName: 'Manufacturer Name',
            name: 'manufacturerName',
            type: 'string',
            default: '',
            placeholder: 'Acme GmbH',
            description: 'Legal manufacturer name included in the ENISA Early Warning Draft',
          },
          {
            displayName: 'Product Name Override',
            name: 'productName',
            type: 'string',
            default: '',
            description: 'Optional override for SBOM metadata.component.name',
          },
          {
            displayName: 'Coordinator CSIRT Member State',
            name: 'csirtMemberState',
            type: 'string',
            default: 'DE',
            description: 'Two-letter EU Member State code for coordinator CSIRT (e.g. DE, FR, NL)',
          },
        ],
      },
    ],
  };

  async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
    const items = this.getInputData();
    const returnData: INodeExecutionData[] = [];

    for (let itemIndex = 0; itemIndex < items.length; itemIndex += 1) {
      try {
        const rawSbom = this.getNodeParameter('sbomJson', itemIndex, items[itemIndex]?.json?.sbom);
        const rawAdvisories = this.getNodeParameter(
          'advisoriesJson',
          itemIndex,
          items[itemIndex]?.json?.advisories ?? [],
        );
        const rawOpenVex = this.getNodeParameter(
          'openVexJson',
          itemIndex,
          items[itemIndex]?.json?.openVex ?? null,
        );
        const blockOnSeverities = (this.getNodeParameter('blockOnSeverities', itemIndex, [
          'CRITICAL',
        ]) ?? ['CRITICAL']) as VulnerabilitySeverity[];
        const failOnBlock = Boolean(this.getNodeParameter('failOnBlock', itemIndex, false));
        const extraOptions = (this.getNodeParameter('options', itemIndex, {}) ?? {}) as IDataObject;

        const sbom = parseOptionalJson<unknown>(rawSbom, null);
        const advisories = parseOptionalJson<AdvisoryInput[]>(rawAdvisories, []);
        const openVex = parseOptionalJson<unknown>(rawOpenVex, null);

        if (!Array.isArray(advisories)) {
          throw new Error('advisoriesJson must be a JSON array of vulnerability records.');
        }

        const result = evaluateCraSbomGate({
          sbom,
          advisories,
          openVex,
          blockOnSeverities,
          evaluationTimestamp:
            typeof extraOptions.evaluationTimestamp === 'string' &&
            extraOptions.evaluationTimestamp.trim()
              ? extraOptions.evaluationTimestamp.trim()
              : undefined,
          defaultDetectedAt:
            typeof extraOptions.defaultDetectedAt === 'string' &&
            extraOptions.defaultDetectedAt.trim()
              ? extraOptions.defaultDetectedAt.trim()
              : undefined,
          requireVexJustification:
            extraOptions.requireVexJustification !== undefined
              ? Boolean(extraOptions.requireVexJustification)
              : true,
          includeEmbeddedSbomVulnerabilities:
            extraOptions.includeEmbeddedSbomVulnerabilities !== undefined
              ? Boolean(extraOptions.includeEmbeddedSbomVulnerabilities)
              : true,
          manufacturerName:
            typeof extraOptions.manufacturerName === 'string'
              ? extraOptions.manufacturerName
              : undefined,
          productName:
            typeof extraOptions.productName === 'string' ? extraOptions.productName : undefined,
          csirtMemberState:
            typeof extraOptions.csirtMemberState === 'string'
              ? extraOptions.csirtMemberState
              : 'DE',
        });

        if (failOnBlock && result.gateVerdict === 'BLOCK') {
          const msg = `CraSbomGate BLOCKED release "${result.sbomMetadata.productName}": ${result.counts.activelyExploitedActive} actively exploited (KEV) / ${result.counts.activeFindings} active finding(s). Earliest 24h ENISA deadline: ${result.earliestDeadlines.earlyWarning24h ?? 'N/A'}.`;
          if (this.continueOnFail()) {
            returnData.push({
              json: {
                ...(result as unknown as IDataObject),
                error: msg,
              },
              pairedItem: { item: itemIndex },
            });
            continue;
          }
          throw new NodeOperationError(this.getNode(), msg, { itemIndex });
        }

        returnData.push({
          json: result as unknown as IDataObject,
          pairedItem: { item: itemIndex },
        });
      } catch (err) {
        if (err instanceof NodeOperationError) {
          throw err;
        }
        const message = err instanceof Error ? err.message : String(err);
        if (this.continueOnFail()) {
          returnData.push({
            json: {
              gateVerdict: 'BLOCK',
              error: message,
            },
            pairedItem: { item: itemIndex },
          });
          continue;
        }
        throw new NodeOperationError(this.getNode(), message, { itemIndex });
      }
    }

    return [returnData];
  }
}
