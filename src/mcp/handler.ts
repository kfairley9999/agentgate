import { AgentGateError } from '../errors.js';
import { resolveAgent, resolveToolRule } from '../policy.js';
import type { AgentGate } from '../gate.js';
import { unwrapValue } from '../taint.js';
import type { DownstreamToolInfo, DownstreamTools } from '../types.js';

export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: unknown;
}

export interface JsonRpcSuccess {
  jsonrpc: '2.0';
  id: string | number | null;
  result: unknown;
}

export interface JsonRpcError {
  jsonrpc: '2.0';
  id: string | number | null;
  error: { code: number; message: string; data?: unknown };
}

export type JsonRpcResponse = JsonRpcSuccess | JsonRpcError;

export interface McpHandlerOptions {
  gate: AgentGate;
  agentId: string;
  downstream: DownstreamTools;
  serverName?: string;
  serverVersion?: string;
}

const JSONRPC_INVALID_PARAMS = -32602;
const JSONRPC_METHOD_NOT_FOUND = -32601;
const JSONRPC_INTERNAL = -32603;
const MCP_DENIED = -32001;

export function createMcpHandler(
  options: McpHandlerOptions,
): (request: JsonRpcRequest) => Promise<JsonRpcResponse | undefined> {
  const name = options.serverName ?? 'agentgate';
  const version = options.serverVersion ?? '0.1.0';
  const { gate, agentId, downstream } = options;

  return async (request) => {
    if (request.jsonrpc !== '2.0' || !request.method) {
      return error(request.id ?? null, JSONRPC_INVALID_PARAMS, 'Invalid JSON-RPC request');
    }
    // Notifications have no id; ignore anything we don't handle.
    const isNotification = request.id === undefined;

    try {
      switch (request.method) {
        case 'initialize':
          return success(request.id ?? null, {
            protocolVersion: '2024-11-05',
            capabilities: { tools: {} },
            serverInfo: { name, version },
          });
        case 'notifications/initialized':
        case 'initialized':
          return undefined;
        case 'ping':
          return isNotification ? undefined : success(request.id ?? null, {});
        case 'tools/list':
          return success(request.id ?? null, {
            tools: await listVisible(gate, agentId, downstream),
          });
        case 'tools/call':
          return success(
            request.id ?? null,
            await callTool(gate, agentId, downstream, request.params),
          );
        default:
          if (isNotification) return undefined;
          return error(
            request.id ?? null,
            JSONRPC_METHOD_NOT_FOUND,
            `Method not found: ${request.method}`,
          );
      }
    } catch (err) {
      const id = request.id ?? null;
      if (err instanceof AgentGateError) {
        return error(id, MCP_DENIED, err.message, {
          code: err.code,
          agentId: err.agentId,
          tool: err.tool,
        });
      }
      const message = err instanceof Error ? err.message : 'Internal error';
      return error(id, JSONRPC_INTERNAL, message);
    }
  };
}

async function listVisible(
  gate: AgentGate,
  agentId: string,
  downstream: DownstreamTools,
): Promise<DownstreamToolInfo[]> {
  const listed = await downstream.list();
  return listed.filter((tool) => gate.toolAccess(agentId, tool.name) !== 'deny');
}

async function callTool(
  gate: AgentGate,
  agentId: string,
  downstream: DownstreamTools,
  params: unknown,
): Promise<{ content: Array<{ type: 'text'; text: string }>; isError?: boolean }> {
  if (params === null || typeof params !== 'object' || Array.isArray(params)) {
    throw new Error('tools/call params must be an object');
  }
  const rec = params as Record<string, unknown>;
  const name = rec.name;
  if (typeof name !== 'string' || name.length === 0) {
    throw new Error('tools/call requires a tool name');
  }
  const args =
    rec.arguments === undefined
      ? {}
      : rec.arguments !== null && typeof rec.arguments === 'object' && !Array.isArray(rec.arguments)
        ? (rec.arguments as Record<string, unknown>)
        : (() => {
            throw new Error('tools/call arguments must be an object');
          })();

  await gate.authorize({ agentId, tool: name, args });
  const raw = await downstream.call(name, args);
  const unwrapped = unwrapValue(raw);
  const rule = resolveToolRule(resolveAgent(gate.policy, agentId), name);
  if (rule?.sourceClass === 'untrusted') {
    const marked = gate.markUntrusted(unwrapped, { source: name });
    return { content: [{ type: 'text', text: jsonSafe(marked.value) }] };
  }
  return { content: [{ type: 'text', text: jsonSafe(unwrapped) }] };
}

function jsonSafe(value: unknown): string {
  if (typeof value === 'string') return value;
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

function success(id: string | number | null, result: unknown): JsonRpcSuccess {
  return { jsonrpc: '2.0', id, result };
}

function error(
  id: string | number | null,
  code: number,
  message: string,
  data?: unknown,
): JsonRpcError {
  const err: JsonRpcError['error'] = { code, message };
  if (data !== undefined) err.data = data;
  return { jsonrpc: '2.0', id, error: err };
}

export class InProcessDownstream implements DownstreamTools {
  constructor(
    private readonly tools: Record<
      string,
      {
        description?: string;
        inputSchema?: Record<string, unknown>;
        handler: (args: Record<string, unknown>) => unknown;
      }
    >,
  ) {}

  list(): Promise<DownstreamToolInfo[]> {
    return Promise.resolve(
      Object.entries(this.tools).map(([name, spec]) => {
        const info: DownstreamToolInfo = { name };
        if (spec.description !== undefined) info.description = spec.description;
        if (spec.inputSchema !== undefined) info.inputSchema = spec.inputSchema;
        return info;
      }),
    );
  }

  async call(name: string, args: Record<string, unknown>): Promise<unknown> {
    const spec = this.tools[name];
    if (!spec) throw new Error(`Unknown downstream tool "${name}"`);
    return await spec.handler(args);
  }
}
