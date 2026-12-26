import {
  CustomPatternRule,
  redactPayload,
  RedactorOptions,
} from '../../core/redactor';
import {
  IDataObject,
  IExecuteFunctions,
  INodeExecutionData,
  INodeType,
  INodeTypeDescription,
  NodeConnectionTypes,
  NodeOperationError,
} from '../../types/n8n';

function parseJsonParam<T>(raw: unknown, label: string): T {
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!trimmed) {
      throw new Error(`Parameter "${label}" must not be empty.`);
    }
    return JSON.parse(trimmed) as T;
  }
  return raw as T;
}

export class ZeroLeakRedactor implements INodeType {
  description: INodeTypeDescription = {
    displayName: 'Zero-Leak Redactor',
    name: 'zeroLeakRedactor',
    icon: 'file:zeroLeakRedactor.svg',
    group: ['transform'],
    version: 1,
    subtitle: '={{$parameter["failOnSecret"] ? "Block on Secret" : "Redact & Pass"}}',
    description:
      'AI Agent PII & Secret Firewall — redact API keys, JWTs, Bearer tokens, Luhn credit cards, IBANs, emails, phones, and nested URL secrets before LLM or HTTP nodes',
    defaults: {
      name: 'Zero-Leak Redactor',
      color: '#0F766E',
    },
    inputs: [NodeConnectionTypes.Main],
    outputs: [NodeConnectionTypes.Main],
    usableAsTool: true,
    properties: [
      {
        displayName: 'Input Mode',
        name: 'inputMode',
        type: 'options',
        default: 'entireItem',
        noDataExpression: true,
        options: [
          {
            name: 'Entire Input Item JSON',
            value: 'entireItem',
            description: 'Recursively redact every property of the incoming n8n item JSON',
          },
          {
            name: 'Specific Field Name',
            value: 'field',
            description: 'Redact a single property from the incoming n8n item (e.g. prompt, body)',
          },
          {
            name: 'Direct Expression / Text',
            value: 'expression',
            description: 'Redact an explicit string or JSON value supplied via expression or AI tool input',
          },
        ],
      },
      {
        displayName: 'Field Name',
        name: 'fieldName',
        type: 'string',
        default: 'prompt',
        required: true,
        displayOptions: {
          show: {
            inputMode: ['field'],
          },
        },
        description: 'Top-level property name on the input item JSON to sanitize',
      },
      {
        displayName: 'Input Payload',
        name: 'inputData',
        type: 'string',
        typeOptions: {
          rows: 4,
        },
        default: '',
        required: true,
        displayOptions: {
          show: {
            inputMode: ['expression'],
          },
        },
        description: 'Raw text or JSON payload to scan and redact',
      },
      {
        displayName: 'Fail on Critical Secret',
        name: 'failOnSecret',
        type: 'boolean',
        default: true,
        description:
          'Whether to halt workflow execution if critical secrets (API keys, JWTs, Bearer tokens, private keys, credit cards, DB/URL secrets) are detected',
      },
      {
        displayName: 'Redact Secrets & Tokens',
        name: 'redactSecrets',
        type: 'boolean',
        default: true,
        description:
          'Redact API keys, JWTs, Bearer/Basic tokens, private keys, DB URLs, and sensitive headers',
      },
      {
        displayName: 'Redact PII (Email & Phone)',
        name: 'redactPii',
        type: 'boolean',
        default: true,
        description: 'Redact email addresses, EU/international phone numbers, and PII fields',
      },
      {
        displayName: 'Redact Payment Data (Credit Card & IBAN)',
        name: 'redactPayment',
        type: 'boolean',
        default: true,
        description: 'Redact Luhn-verified credit card PANs and ISO 13616 Mod-97 verified IBANs',
      },
      {
        displayName: 'Redact Nested URL Secrets',
        name: 'redactUrls',
        type: 'boolean',
        default: true,
        description:
          'Recursively sanitize URL credentials, query secrets, hash fragments, and percent-encoded nested URLs',
      },
      {
        displayName: 'Options',
        name: 'options',
        type: 'collection',
        placeholder: 'Add Option',
        default: {},
        options: [
          {
            displayName: 'Pseudonymize Markers (Deterministic Hash Tag)',
            name: 'pseudonymize',
            type: 'boolean',
            default: false,
            description:
              'Append an 8-char SHA-256 tag to markers ([REDACTED:EMAIL:a1b2c3d4]) so LLM reasoning preserves entity co-reference without leaking PII',
          },
          {
            displayName: 'Allowlist Keys (Comma-Separated)',
            name: 'allowlistKeys',
            type: 'string',
            default: '',
            placeholder: 'model,temperature,max_tokens',
            description: 'Case-insensitive object or query keys exempted from key-based redaction',
          },
          {
            displayName: 'Custom Patterns (JSON Array)',
            name: 'customPatternsJson',
            type: 'json',
            default: '[]',
            description:
              'Optional array of custom regex rules: [{"name":"INTERNAL_ID","pattern":"INT-[0-9]{8}","severity":"high"}]',
          },
          {
            displayName: 'Deterministic Timestamp Override (ISO-8601)',
            name: 'timestampOverride',
            type: 'string',
            default: '',
            placeholder: '2026-12-26T00:00:00.000Z',
            description: 'Optional fixed UTC timestamp for reproducible compliance audits and tests',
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
        const inputMode = String(this.getNodeParameter('inputMode', itemIndex, 'entireItem'));
        const failOnSecret = Boolean(this.getNodeParameter('failOnSecret', itemIndex, true));
        const redactSecrets = Boolean(this.getNodeParameter('redactSecrets', itemIndex, true));
        const redactPii = Boolean(this.getNodeParameter('redactPii', itemIndex, true));
        const redactPayment = Boolean(this.getNodeParameter('redactPayment', itemIndex, true));
        const redactUrls = Boolean(this.getNodeParameter('redactUrls', itemIndex, true));
        const extraOptions = (this.getNodeParameter('options', itemIndex, {}) ?? {}) as IDataObject;

        const allowlistRaw = typeof extraOptions.allowlistKeys === 'string' ? extraOptions.allowlistKeys : '';
        const allowlistKeys = allowlistRaw
          .split(',')
          .map((k) => k.trim())
          .filter(Boolean);

        let customPatterns: CustomPatternRule[] = [];
        if (extraOptions.customPatternsJson !== undefined && extraOptions.customPatternsJson !== '') {
          const parsed = parseJsonParam<unknown>(extraOptions.customPatternsJson, 'customPatternsJson');
          if (!Array.isArray(parsed)) {
            throw new Error('customPatternsJson must be a JSON array.');
          }
          customPatterns = parsed as CustomPatternRule[];
        }

        const timestampOverride =
          typeof extraOptions.timestampOverride === 'string' && extraOptions.timestampOverride.trim()
            ? extraOptions.timestampOverride.trim()
            : undefined;

        let targetPayload: unknown;
        if (inputMode === 'field') {
          const fieldName = String(this.getNodeParameter('fieldName', itemIndex, 'prompt'));
          targetPayload = items[itemIndex]?.json?.[fieldName];
        } else if (inputMode === 'expression') {
          targetPayload = this.getNodeParameter('inputData', itemIndex, '');
        } else {
          targetPayload = items[itemIndex]?.json ?? {};
        }

        const redactorOptions: RedactorOptions = {
          redactSecrets,
          redactPii,
          redactPayment,
          redactUrls,
          failOnSecret,
          pseudonymize: Boolean(extraOptions.pseudonymize),
          allowlistKeys,
          customPatterns,
          timestampOverride,
        };

        const result = redactPayload(targetPayload, redactorOptions);

        if (result.blocked) {
          const categories = Object.keys(result.redactionManifest.countsByCategory).sort().join(', ');
          const msg = `ZeroLeakRedactor blocked item ${itemIndex}: detected ${result.redactionManifest.criticalSecretCount} critical secret(s) [${categories}] (auditHash: ${result.auditHash}).`;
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
          throw new NodeOperationError(this.getNode(), msg, {
            itemIndex,
            description:
              'Execution halted because failOnSecret is enabled and critical secret material was detected before reaching downstream LLM/HTTP nodes.',
          });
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
              blocked: true,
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
