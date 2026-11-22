#!/usr/bin/env node
import { pathToFileURL } from 'node:url';
import { AgentGate } from '../gate.js';
import { FileAuditLog, MemoryAuditLog } from '../audit.js';
import { createMcpHandler, InProcessDownstream } from '../mcp/handler.js';
import { runStdioLoop } from '../mcp/stdio.js';
import { loadPolicyFile } from '../policy.js';
import type { ToolHandler } from '../types.js';

export async function main(argv = process.argv.slice(2)): Promise<void> {
  const args = parseArgs(argv);
  if (args.help) {
    process.stdout.write(usage());
    return;
  }
  if (!args.policy || !args.agentId) {
    process.stderr.write(usage());
    process.exitCode = 2;
    return;
  }
  const policy = await loadPolicyFile(args.policy);
  const audit = args.audit ? new FileAuditLog(args.audit) : new MemoryAuditLog();
  const tools = args.toolsModule ? await loadTools(args.toolsModule) : {};
  const gate = new AgentGate({ policy, audit, tools: mapHandlers(tools) });
  const handler = createMcpHandler({
    gate,
    agentId: args.agentId,
    downstream: new InProcessDownstream(tools),
    serverName: 'agentgate-proxy',
    serverVersion: '0.1.0',
  });
  await runStdioLoop(handler);
}

function mapHandlers(
  tools: ConstructorParameters<typeof InProcessDownstream>[0],
): Record<string, ToolHandler> {
  const out: Record<string, ToolHandler> = {};
  for (const [name, spec] of Object.entries(tools)) {
    out[name] = spec.handler;
  }
  return out;
}

async function loadTools(
  modulePath: string,
): Promise<ConstructorParameters<typeof InProcessDownstream>[0]> {
  const loaded = (await import(pathToFileURL(modulePath).href)) as {
    default?: unknown;
    tools?: unknown;
  };
  const tools = loaded.tools ?? loaded.default;
  if (tools === null || typeof tools !== 'object') {
    throw new Error(`Tools module ${modulePath} must export { tools } or a default object`);
  }
  return tools as ConstructorParameters<typeof InProcessDownstream>[0];
}

function parseArgs(argv: string[]): {
  policy?: string;
  agentId?: string;
  audit?: string;
  toolsModule?: string;
  help: boolean;
} {
  const out: {
    policy?: string;
    agentId?: string;
    audit?: string;
    toolsModule?: string;
    help: boolean;
  } = { help: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = (): string => {
      const v = argv[i + 1];
      if (v === undefined) throw new Error(`Missing value for ${a}`);
      i += 1;
      return v;
    };
    if (a === '-h' || a === '--help') out.help = true;
    else if (a === '--policy') out.policy = next();
    else if (a === '--agent-id') out.agentId = next();
    else if (a === '--audit') out.audit = next();
    else if (a === '--tools') out.toolsModule = next();
    else if (a?.startsWith('-')) throw new Error(`Unknown flag ${a}`);
  }
  return out;
}

function usage(): string {
  return `agentgate-proxy — MCP policy proxy (stdio)

Usage:
  agentgate-proxy --policy <file.json> --agent-id <id> [--tools <module.js>] [--audit <file.jsonl>]

The process speaks JSON-RPC over stdio (Content-Length framing or newline-delimited JSON).
It lists and invokes only the tools the given agent is allowed to use.
`;
}

const entry = process.argv[1] ?? '';
if (entry.endsWith('proxy.ts') || entry.endsWith('proxy.js')) {
  main().catch((err: unknown) => {
    process.stderr.write(`${err instanceof Error ? (err.stack ?? err.message) : String(err)}\n`);
    process.exitCode = 1;
  });
}
