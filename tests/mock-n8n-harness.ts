import {
  IDataObject,
  IExecuteFunctions,
  INode,
  INodeExecutionData,
  INodeType,
  NodeConnectionType,
} from '../src/types/n8n';

export interface MockRunOptions {
  continueOnFail?: boolean;
  nodeName?: string;
}

/**
 * Lightweight n8n-workflow IExecuteFunctions harness for deterministic standalone testing
 * of Community Nodes without downloading the full n8n runtime.
 */
export async function executeNodeWithMock(
  nodeType: INodeType,
  items: INodeExecutionData[],
  params: Record<string, unknown> = {},
  options: MockRunOptions = {},
): Promise<INodeExecutionData[]> {
  const node: INode = {
    id: `mock-${nodeType.description.name}`,
    name: options.nodeName ?? nodeType.description.displayName,
    type: `@veristack/n8n-nodes-compliance-guard.${nodeType.description.name}`,
    typeVersion: Array.isArray(nodeType.description.version)
      ? (nodeType.description.version[0] ?? 1)
      : nodeType.description.version,
    position: [0, 0],
    parameters: params as IDataObject,
    continueOnFail: Boolean(options.continueOnFail),
  };

  const ctx: IExecuteFunctions = {
    getInputData(_inputIndex?: number, _connectionType?: NodeConnectionType): INodeExecutionData[] {
      return items;
    },
    getNodeParameter(parameterName: string, itemIndex: number, fallbackValue?: unknown): unknown {
      if (Object.prototype.hasOwnProperty.call(params, parameterName)) {
        const val = params[parameterName];
        if (typeof val === 'function') {
          return (val as (idx: number) => unknown)(itemIndex);
        }
        return val;
      }
      // Support dot-path lookups into nested collections (e.g. "options.pseudonymize")
      if (parameterName.includes('.')) {
        const segments = parameterName.split('.');
        let cursor: unknown = params;
        for (const seg of segments) {
          if (cursor && typeof cursor === 'object' && seg in (cursor as Record<string, unknown>)) {
            cursor = (cursor as Record<string, unknown>)[seg];
          } else {
            return fallbackValue;
          }
        }
        return cursor;
      }
      return fallbackValue;
    },
    continueOnFail(): boolean {
      return Boolean(options.continueOnFail);
    },
    getNode(): INode {
      return node;
    },
    helpers: {
      returnJsonArray(jsonData: IDataObject | IDataObject[]): INodeExecutionData[] {
        const list = Array.isArray(jsonData) ? jsonData : [jsonData];
        return list.map((json) => ({ json }));
      },
      constructExecutionMetaData(inputData, meta) {
        return inputData.map((d) => ({ ...d, pairedItem: meta.itemData }));
      },
    },
  };

  const outputs = await nodeType.execute.call(ctx);
  return outputs[0] ?? [];
}
