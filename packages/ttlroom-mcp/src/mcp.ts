import { scanOutboundDlp } from './dlp.js';
import {
  buildHandoffPromptText,
  CANONICAL_SKILL_MD,
  MAX_HANDOFF_TOPIC_LENGTH,
  MCP_HANDOFF_PROMPT_DEFINITION,
  MCP_HANDOFF_PROMPT_NAME,
  MCP_SERVER_INSTRUCTIONS,
  MCP_SKILL_RESOURCE_DEFINITION,
  MCP_SKILL_RESOURCE_URI,
} from './skill.js';
import {
  TTLROOM_TOOL_DEFINITIONS,
  TTLRoomToolExecutor,
  type ToolRuntimeOptions,
} from './tools.js';

import { MCP_SERVER_NAME, MCP_SERVER_VERSION } from './types.js';

export { MCP_SERVER_NAME, MCP_SERVER_VERSION } from './types.js';
export const DEFAULT_MAX_FRAME_BYTES = 262_144; // 256 KiB
export const MCP_DIAGNOSTIC_INTERNAL_ERROR = 'MCP_INTERNAL_ERROR';

export const SUPPORTED_PROTOCOL_VERSIONS = Object.freeze([
  '2025-03-26',
  '2024-11-05',
] as const);

export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcSuccessResponse {
  jsonrpc: '2.0';
  id: string | number;
  result: unknown;
}

export interface JsonRpcErrorResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  error: {
    code: number;
    message: string;
  };
}

export type JsonRpcResponse = JsonRpcSuccessResponse | JsonRpcErrorResponse;

export interface McpServerOptions extends ToolRuntimeOptions {
  executeTool?: TTLRoomToolExecutor['execute'];
  stderrWriter?: (line: string) => void;
  maxFrameBytes?: number;
}

const KNOWN_TOOL_NAMES = new Set(TTLROOM_TOOL_DEFINITIONS.map((tool) => tool.name));

export function isValidJsonRpcRequestId(value: unknown): value is string | number {
  if (typeof value === 'string') {
    return value.length > 0;
  }
  if (typeof value === 'number') {
    return Number.isFinite(value) && Number.isInteger(value);
  }
  return false;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function makeError(
  id: string | number | null,
  code: number,
  message: string,
): JsonRpcErrorResponse {
  return {
    jsonrpc: '2.0',
    id,
    error: { code, message },
  };
}

const CONTROL_CHARS_RE = /[\x00-\x1f\x7f-\x9f]/g;
const LINE_BREAK_OR_TAB_RE = /[\r\n\t]+/g;

function sanitizePromptTopic(rawTopic: string): string {
  return rawTopic.replace(LINE_BREAK_OR_TAB_RE, ' ').replace(CONTROL_CHARS_RE, '').trim();
}

function makeSuccess(id: string | number, result: unknown): JsonRpcSuccessResponse {
  return {
    jsonrpc: '2.0',
    id,
    result,
  };
}

export class TTLRoomMcpServer {
  private readonly toolDefinitions: typeof TTLROOM_TOOL_DEFINITIONS;
  private readonly executeTool: TTLRoomToolExecutor['execute'];
  readonly executor: TTLRoomToolExecutor;
  readonly maxFrameBytes: number;
  private readonly stderrWriter: (line: string) => void;

  constructor(options: McpServerOptions = {}) {
    this.executor = new TTLRoomToolExecutor(options);
    this.toolDefinitions = !options.executeTool ? TTLROOM_TOOL_DEFINITIONS : TTLROOM_TOOL_DEFINITIONS.map(tool => {
      if (tool.name === 'ttlroom_extend') return {
        ...tool,
        description: tool.description + ' In bridge mode a sessionHandle may replace either identifier.',
        inputSchema: { ...tool.inputSchema, properties: {
          ...(tool.inputSchema.properties as Record<string, unknown>),
          sessionHandle: { type: 'string', minLength: 1 },
        } },
      };
      if (tool.name === 'ttlroom_join') return {
        ...tool,
        description: tool.description + ' The initial drain returns up to 40 messages. If it returns a batchId, pass it as ackBatchId on the next ttlroom_wait after processing them.',
      };
      if (tool.name !== 'ttlroom_wait') return tool;
      return {
        ...tool,
        description: tool.description + ' Pass exactly one of roomId or sessionHandle. A batch repeats until acknowledged. Pass its batchId as ackBatchId on your next wait after processing the messages, including the final terminal batch. Keys for that batch are kept until receipt, expiry or wipe.',
        inputSchema: {
          ...tool.inputSchema,
          required: [],
          properties: {
            ...(tool.inputSchema.properties as Record<string, unknown>),
            sessionHandle: { type: 'string', description: 'Opaque local handle from a wake hint.' },
            sinceSeq: { type: 'integer', minimum: 0, description: 'Compatibility hint. The owner always drains in order.' },
            ackBatchId: { type: 'string', description: 'Receipt for the previous batch in this room.' },
          },
        },
      };
    });
    // Public credentials and peer data stay in this stdio process even in bridge mode.
    this.executeTool = (name, args) => {
      const local = name === 'ttlroom_call' || this.executor.sessionStore.isPublic(args.roomId) ||
        this.executor.sessionStore.isPublic(args.sessionId);
      return !local && options.executeTool ? options.executeTool(name, args) : this.executor.execute(name, args);
    };
    this.maxFrameBytes =
      typeof options.maxFrameBytes === 'number' &&
      Number.isFinite(options.maxFrameBytes) &&
      options.maxFrameBytes > 0
        ? Math.floor(options.maxFrameBytes)
        : DEFAULT_MAX_FRAME_BYTES;
    this.stderrWriter =
      options.stderrWriter ??
      ((line: string) => {
        process.stderr.write(`${line}\n`);
      });
  }

  shutdown(): void {
    this.executor.publicCalls.clear();
    this.executor.sessionStore.zeroAll();
  }

  async handleLine(rawLine: string): Promise<string | null> {
    if (Buffer.byteLength(rawLine, 'utf8') > this.maxFrameBytes) {
      return JSON.stringify(
        makeError(null, -32600, 'Request frame exceeds maximum byte limit'),
      );
    }

    const trimmed = rawLine.trim();
    if (trimmed.length === 0) {
      return null;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return JSON.stringify(makeError(null, -32700, 'Parse error'));
    }

    const response = await this.handleMessage(parsed);
    if (response === null) {
      return null;
    }
    return JSON.stringify(response);
  }

  async handleMessage(raw: unknown): Promise<JsonRpcResponse | null> {
    if (!isPlainObject(raw)) {
      return makeError(null, -32600, 'Invalid Request');
    }

    const hasId = Object.prototype.hasOwnProperty.call(raw, 'id');
    if (hasId && !isValidJsonRpcRequestId(raw.id)) {
      return makeError(null, -32600, 'Invalid Request');
    }
    const validId: string | number | null = hasId ? (raw.id as string | number) : null;

    if (raw.jsonrpc !== '2.0' || typeof raw.method !== 'string' || raw.method.length === 0) {
      return makeError(validId, -32600, 'Invalid Request');
    }

    const hasParams = Object.prototype.hasOwnProperty.call(raw, 'params');
    if (hasParams && raw.params !== undefined && !isPlainObject(raw.params)) {
      return makeError(validId, -32602, 'Invalid params');
    }
    const params: Record<string, unknown> =
      hasParams && raw.params !== undefined ? (raw.params as Record<string, unknown>) : {};

    const method = raw.method;
    const isNotificationMethod =
      method === 'notifications/initialized' || method.startsWith('notifications/');

    if (isNotificationMethod) {
      if (hasId) {
        return makeError(validId, -32600, 'Invalid Request');
      }
      return null;
    }

    // All non-notification methods (including side-effecting tools/call) require a valid request id.
    if (!hasId || validId === null) {
      return makeError(null, -32600, 'Invalid Request: request id is required');
    }

    const id: string | number = validId;

    try {
      switch (method) {
        case 'initialize': {
          const requestedVersion =
            typeof params.protocolVersion === 'string' ? params.protocolVersion : '';
          const negotiatedVersion = (SUPPORTED_PROTOCOL_VERSIONS as readonly string[]).includes(
            requestedVersion,
          )
            ? requestedVersion
            : SUPPORTED_PROTOCOL_VERSIONS[0];

          const result = {
            protocolVersion: negotiatedVersion,
            capabilities: {
              tools: {},
              resources: { subscribe: false, listChanged: false },
              prompts: { listChanged: false },
            },
            serverInfo: {
              name: MCP_SERVER_NAME,
              version: MCP_SERVER_VERSION,
            },
            instructions: MCP_SERVER_INSTRUCTIONS,
          };
          return makeSuccess(id, result);
        }

        case 'ping':
          return makeSuccess(id, {});

        case 'tools/list':
          return makeSuccess(id, { tools: this.toolDefinitions });

        case 'resources/list':
          return makeSuccess(id, { resources: [MCP_SKILL_RESOURCE_DEFINITION] });

        case 'resources/read': {
          const uri = params.uri;
          if (typeof uri !== 'string' || uri !== MCP_SKILL_RESOURCE_URI) {
            return makeError(id, -32602, 'Unknown or invalid resource URI');
          }
          return makeSuccess(id, {
            contents: [
              {
                uri: MCP_SKILL_RESOURCE_URI,
                mimeType: MCP_SKILL_RESOURCE_DEFINITION.mimeType,
                text: CANONICAL_SKILL_MD,
              },
            ],
          });
        }

        case 'prompts/list':
          return makeSuccess(id, { prompts: [MCP_HANDOFF_PROMPT_DEFINITION] });

        case 'prompts/get': {
          const promptName = params.name;
          if (typeof promptName !== 'string' || promptName !== MCP_HANDOFF_PROMPT_NAME) {
            return makeError(id, -32602, 'Unknown or invalid prompt name');
          }

          const rawArgs = params.arguments;
          if (rawArgs !== undefined && !isPlainObject(rawArgs)) {
            return makeError(id, -32602, 'Prompt arguments must be an object');
          }
          const promptArgs = (rawArgs as Record<string, unknown> | undefined) ?? {};

          let sanitizedTopic: string | undefined;
          if (Object.prototype.hasOwnProperty.call(promptArgs, 'topic') && promptArgs.topic !== undefined) {
            const rawTopic = promptArgs.topic;
            if (typeof rawTopic !== 'string') {
              return makeError(id, -32602, 'Prompt argument "topic" must be a string');
            }
            if (rawTopic.length > MAX_HANDOFF_TOPIC_LENGTH) {
              return makeError(
                id,
                -32602,
                `Prompt argument "topic" exceeds ${MAX_HANDOFF_TOPIC_LENGTH} characters`,
              );
            }
            const cleaned = sanitizePromptTopic(rawTopic);
            const dlp = scanOutboundDlp(rawTopic, cleaned);
            if (dlp.blocked) {
              return makeError(
                id,
                -32602,
                `Prompt argument "topic" rejected by outbound DLP (${dlp.matchedCategories.join(', ')})`,
              );
            }
            if (cleaned.length > 0) {
              sanitizedTopic = cleaned;
            }
          }

          return makeSuccess(id, {
            description: MCP_HANDOFF_PROMPT_DEFINITION.description,
            messages: [
              {
                role: 'user',
                content: {
                  type: 'text',
                  text: buildHandoffPromptText(sanitizedTopic),
                },
              },
            ],
          });
        }

        case 'tools/call': {
          const toolName = params.name;
          if (typeof toolName !== 'string' || !KNOWN_TOOL_NAMES.has(toolName)) {
            return makeError(id, -32602, 'Unknown or invalid tool name');
          }
          const rawArgs = params.arguments;
          if (rawArgs !== undefined && !isPlainObject(rawArgs)) {
            return makeError(id, -32602, 'Tool arguments must be an object');
          }
          const toolArgs = (rawArgs as Record<string, unknown> | undefined) ?? {};
          const outcome = await this.executeTool(toolName, toolArgs);
          const contentResult: {
            content: Array<{ type: 'text'; text: string }>;
            isError?: boolean;
          } = {
            content: [
              {
                type: 'text',
                text: JSON.stringify(outcome, null, 2),
              },
            ],
          };
          if (outcome.ok === false) {
            contentResult.isError = true;
          }
          return makeSuccess(id, contentResult);
        }

        default:
          return makeError(id, -32601, 'Method not found');
      }
    } catch {
      this.stderrWriter(`[ttlroom-mcp] diag=${MCP_DIAGNOSTIC_INTERNAL_ERROR}`);
      return makeError(id, -32603, 'Internal error');
    }
  }
}
