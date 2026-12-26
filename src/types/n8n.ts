/**
 * n8n-workflow compatible TypeScript interfaces for Community Nodes (API v1).
 *
 * Compatible with n8n >= 1.x / 2.x / 3.x runtimes (including AI Agent `usableAsTool: true`)
 * while allowing zero-dependency runtime packaging and standalone test execution.
 */

export type GenericValue = string | object | number | boolean | undefined | null;

export interface IDataObject {
  [key: string]: GenericValue | IDataObject | GenericValue[] | IDataObject[];
}

export interface IBinaryData {
  data: string;
  mimeType: string;
  fileType?: string;
  fileName?: string;
  fileExtension?: string;
  fileSize?: string;
}

export interface IBinaryKeyData {
  [key: string]: IBinaryData;
}

export interface IPairedItemData {
  item: number;
  input?: number;
}

export interface INodeExecutionData {
  json: IDataObject;
  binary?: IBinaryKeyData;
  error?: Error;
  pairedItem?: IPairedItemData | IPairedItemData[] | number;
}

export type NodeConnectionType = 'main' | 'ai_tool' | 'ai_agent' | 'ai_languageModel';

export const NodeConnectionTypes = {
  Main: 'main' as NodeConnectionType,
  AiTool: 'ai_tool' as NodeConnectionType,
} as const;

export type NodePropertyTypes =
  | 'boolean'
  | 'collection'
  | 'fixedCollection'
  | 'json'
  | 'multiOptions'
  | 'number'
  | 'options'
  | 'string'
  | 'notice';

export type NodeParameterValue = string | number | boolean | undefined | null;
export type NodeParameterValueType =
  | NodeParameterValue
  | IDataObject
  | NodeParameterValue[]
  | IDataObject[];

export interface IDisplayOptions {
  show?: { [key: string]: Array<NodeParameterValue> };
  hide?: { [key: string]: Array<NodeParameterValue> };
}

export interface INodePropertyOptions {
  name: string;
  value: string | number | boolean;
  description?: string;
  action?: string;
}

export interface INodePropertyCollection {
  displayName: string;
  name: string;
  values: INodeProperties[];
}

export interface INodePropertyTypeOptions {
  rows?: number;
  minValue?: number;
  maxValue?: number;
  numberPrecision?: number;
  multipleValues?: boolean;
  multipleValueButtonText?: string;
  password?: boolean;
  alwaysOpenEditWindow?: boolean;
}

export interface INodeProperties {
  displayName: string;
  name: string;
  type: NodePropertyTypes;
  default: NodeParameterValueType;
  required?: boolean;
  noDataExpression?: boolean;
  description?: string;
  placeholder?: string;
  hint?: string;
  displayOptions?: IDisplayOptions;
  options?: Array<INodePropertyOptions | INodeProperties | INodePropertyCollection>;
  typeOptions?: INodePropertyTypeOptions;
}

export type Icon =
  | `file:${string}`
  | `fa:${string}`
  | { light: `file:${string}`; dark: `file:${string}` };

export type NodeGroup =
  | 'input'
  | 'output'
  | 'organization'
  | 'schedule'
  | 'transform'
  | 'trigger';

export interface INodeTypeDescription {
  displayName: string;
  name: string;
  icon?: Icon;
  group: NodeGroup[];
  version: number | number[];
  subtitle?: string;
  description: string;
  defaults: {
    name: string;
    color?: string;
  };
  inputs: NodeConnectionType[];
  outputs: NodeConnectionType[];
  usableAsTool?: boolean;
  properties: INodeProperties[];
}

export interface INode {
  id: string;
  name: string;
  type: string;
  typeVersion: number;
  position: [number, number];
  parameters: IDataObject;
  disabled?: boolean;
  continueOnFail?: boolean;
}

export interface IExecuteFunctions {
  getInputData(inputIndex?: number, connectionType?: NodeConnectionType): INodeExecutionData[];
  getNodeParameter(
    parameterName: string,
    itemIndex: number,
    fallbackValue?: unknown,
  ): unknown;
  continueOnFail(): boolean;
  getNode(): INode;
  helpers?: {
    returnJsonArray(jsonData: IDataObject | IDataObject[]): INodeExecutionData[];
    constructExecutionMetaData(
      inputData: INodeExecutionData[],
      options: { itemData: IPairedItemData | IPairedItemData[] },
    ): INodeExecutionData[];
  };
}

export interface INodeType {
  description: INodeTypeDescription;
  execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]>;
}

export interface NodeOperationErrorOptions {
  description?: string;
  itemIndex?: number;
  level?: 'warning' | 'error';
}

/**
 * n8n-workflow compatible NodeOperationError.
 * Works identically inside real n8n hosts (duck-typed error contract) and standalone tests.
 */
export class NodeOperationError extends Error {
  public readonly node: INode;
  public readonly description?: string;
  public readonly level: 'warning' | 'error';
  public readonly context: { itemIndex?: number };
  public readonly functionality: 'regular' = 'regular';

  constructor(node: INode, message: string | Error, options: NodeOperationErrorOptions = {}) {
    super(message instanceof Error ? message.message : message);
    this.name = 'NodeOperationError';
    this.node = node;
    this.description = options.description;
    this.level = options.level ?? 'error';
    this.context = options.itemIndex !== undefined ? { itemIndex: options.itemIndex } : {};
    Object.setPrototypeOf(this, new.target.prototype);
  }
}
