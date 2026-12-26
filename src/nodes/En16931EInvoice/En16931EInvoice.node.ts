import {
  EinvoiceProfile,
  generateEn16931Invoice,
  InvoiceInput,
  validateEn16931Xml,
} from '../../core/en16931';
import {
  IDataObject,
  IExecuteFunctions,
  INodeExecutionData,
  INodeType,
  INodeTypeDescription,
  NodeConnectionTypes,
  NodeOperationError,
} from '../../types/n8n';

function parseInvoiceInput(raw: unknown): InvoiceInput {
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!trimmed) {
      throw new Error('invoiceJson must be a non-empty JSON invoice object.');
    }
    return JSON.parse(trimmed) as InvoiceInput;
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('invoiceJson must be a valid EN 16931 invoice JSON object.');
  }
  return raw as InvoiceInput;
}

export class En16931EInvoice implements INodeType {
  description: INodeTypeDescription = {
    displayName: 'EN 16931 E-Invoice',
    name: 'en16931EInvoice',
    icon: 'file:en16931EInvoice.svg',
    group: ['transform'],
    version: 1,
    subtitle:
      '={{$parameter["operation"] === "generate" ? "Generate XRechnung 3.0.2 XML" : "Validate EN 16931 XML"}}',
    description:
      'Germany 2027 XRechnung 3.0.2 & EN 16931 UN/CEFACT CII XML Generator (Invoice 380 / Credit Note 381, BigInt cent-exact math, Leitweg-ID Mod 97-10, Reverse Charge AE) & Validator',
    defaults: {
      name: 'EN 16931 E-Invoice',
      color: '#1D4ED8',
    },
    inputs: [NodeConnectionTypes.Main],
    outputs: [NodeConnectionTypes.Main],
    usableAsTool: true,
    properties: [
      {
        displayName: 'Operation',
        name: 'operation',
        type: 'options',
        noDataExpression: true,
        default: 'generate',
        options: [
          {
            name: 'Generate XRechnung 3.0.2 CII XML',
            value: 'generate',
            action: 'Generate XRechnung 3.0.2 / EN 16931 CII XML',
            description:
              'Generate cent-exact EN 16931 / XRechnung 3.0.2 CII XML for Invoice (380) or Credit Note (381)',
          },
          {
            name: 'Validate EN 16931 XML',
            value: 'validate',
            action: 'Validate EN 16931 / XRechnung CII XML',
            description:
              'Validate raw CII XML against EN 16931 (BR-CO-10..BR-CO-18, BR-CO-15) and German BR-DE rules for IF-node routing',
          },
        ],
      },
      {
        displayName: 'Profile',
        name: 'profile',
        type: 'options',
        default: 'XRECHNUNG_3_0',
        displayOptions: {
          show: {
            operation: ['generate'],
          },
        },
        options: [
          {
            name: 'XRechnung 3.0.2 (Germany B2B / B2G)',
            value: 'XRECHNUNG_3_0',
          },
          {
            name: 'EN 16931 CII (ZUGFeRD 2.3 / Factur-X)',
            value: 'EN16931_CII',
          },
        ],
      },
      {
        displayName: 'Invoice Data (JSON)',
        name: 'invoiceJson',
        type: 'json',
        default: '={{$json}}',
        required: true,
        displayOptions: {
          show: {
            operation: ['generate'],
          },
        },
        description:
          'Structured Invoice (380) or Credit Note (381) object with seller, buyer, paymentMeans, buyerReference/Leitweg-ID, and lines',
      },
      {
        displayName: 'Strict Mode (Throw on Validation Failure)',
        name: 'strictMode',
        type: 'boolean',
        default: false,
        displayOptions: {
          show: {
            operation: ['generate'],
          },
        },
        description:
          'Whether to throw an error if the generated XML fails any EN 16931 or German BR-DE validation check',
      },
      {
        displayName: 'XML Input',
        name: 'xmlInput',
        type: 'string',
        typeOptions: {
          rows: 8,
        },
        default: '={{$json.xml}}',
        required: true,
        displayOptions: {
          show: {
            operation: ['validate'],
          },
        },
        description: 'Raw UN/CEFACT CII EN 16931 / XRechnung 3.0.2 XML string to validate',
      },
      {
        displayName: 'Expected Profile',
        name: 'expectedProfile',
        type: 'options',
        default: 'AUTO',
        displayOptions: {
          show: {
            operation: ['validate'],
          },
        },
        options: [
          {
            name: 'Auto-Detect from Specification ID (BT-24)',
            value: 'AUTO',
          },
          {
            name: 'Enforce XRechnung 3.0.2 (BR-DE Rules)',
            value: 'XRECHNUNG_3_0',
          },
          {
            name: 'Core EN 16931 CII',
            value: 'EN16931_CII',
          },
        ],
      },
      {
        displayName: 'Require Valid KoSIT Leitweg-ID',
        name: 'requireLeitwegId',
        type: 'boolean',
        default: false,
        displayOptions: {
          show: {
            operation: ['validate'],
          },
        },
        description:
          'Require BuyerReference (BT-10) to pass strict KoSIT Leitweg-ID ISO 7064 Mod 97-10 validation (B2G mode)',
      },
      {
        displayName: 'Fail on Invalid XML',
        name: 'failOnInvalid',
        type: 'boolean',
        default: false,
        displayOptions: {
          show: {
            operation: ['validate'],
          },
        },
        description:
          'Whether to throw an error when XML validation fails (leave false to route BR-DE / BR-CO-15 violations with an IF node)',
      },
    ],
  };

  async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
    const items = this.getInputData();
    const returnData: INodeExecutionData[] = [];

    for (let itemIndex = 0; itemIndex < items.length; itemIndex += 1) {
      try {
        const operation = String(this.getNodeParameter('operation', itemIndex, 'generate'));

        if (operation === 'generate') {
          const profile = String(
            this.getNodeParameter('profile', itemIndex, 'XRECHNUNG_3_0'),
          ) as EinvoiceProfile;
          const rawInvoice = this.getNodeParameter('invoiceJson', itemIndex, items[itemIndex]?.json);
          const strictMode = Boolean(this.getNodeParameter('strictMode', itemIndex, false));

          const invoiceInput = parseInvoiceInput(rawInvoice);
          const result = generateEn16931Invoice({
            ...invoiceInput,
            profile: invoiceInput.profile ?? profile,
          });

          if (strictMode && !result.valid) {
            const codes = result.validation.violatedRuleCodes.join(', ');
            const msg = `Generated EN 16931 XML failed validation (${result.validation.errorCount} error(s): ${codes}).`;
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
        } else if (operation === 'validate') {
          const xmlInput = String(this.getNodeParameter('xmlInput', itemIndex, ''));
          const expectedProfile = String(
            this.getNodeParameter('expectedProfile', itemIndex, 'AUTO'),
          ) as EinvoiceProfile | 'AUTO';
          const requireLeitwegId = Boolean(
            this.getNodeParameter('requireLeitwegId', itemIndex, false),
          );
          const failOnInvalid = Boolean(this.getNodeParameter('failOnInvalid', itemIndex, false));

          const result = validateEn16931Xml(xmlInput, {
            expectedProfile,
            requireLeitwegId,
          });

          if (failOnInvalid && !result.valid) {
            const codes = result.violatedRuleCodes.join(', ');
            const msg = `EN 16931 XML validation failed (${result.errorCount} violation(s): ${codes}).`;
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
        } else {
          throw new Error(`Unsupported operation "${operation}". Expected "generate" or "validate".`);
        }
      } catch (err) {
        if (err instanceof NodeOperationError) {
          throw err;
        }
        const message = err instanceof Error ? err.message : String(err);
        if (this.continueOnFail()) {
          returnData.push({
            json: {
              valid: false,
              verdict: 'INVALID',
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
