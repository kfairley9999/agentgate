import { PassThrough } from 'node:stream';
import { describe, expect, it } from 'vitest';
import { createMcpHandler, InProcessDownstream } from '../src/mcp/handler.js';
import { runStdioLoop } from '../src/mcp/stdio.js';
import { defaultTools, defined, makeGate } from './helpers.js';

async function collect(stream: PassThrough): Promise<string> {
  const chunks: Buffer[] = [];
  stream.on('data', (c: Buffer | string) => {
    chunks.push(typeof c === 'string' ? Buffer.from(c) : c);
  });
  await new Promise<void>((resolve) => stream.on('finish', () => resolve()));
  return Buffer.concat(chunks).toString('utf8');
}

describe('MCP stdio loop', () => {
  it('handles newline-delimited JSON-RPC', async () => {
    const { gate } = makeGate();
    const handler = createMcpHandler({
      gate,
      agentId: 'researcher-1',
      downstream: new InProcessDownstream({
        'web.search': { handler: defined(defaultTools['web.search']) },
      }),
    });
    const input = new PassThrough();
    const output = new PassThrough();
    const done = runStdioLoop(handler, input, output);
    const out = collect(output);
    input.write(`${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} })}\n`);
    input.write(`${JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'ping' })}\n`);
    input.write('not-json\n');
    input.end();
    await done;
    output.end();
    const text = await out;
    const lines = text.trim().split('\n');
    expect(lines.length).toBeGreaterThanOrEqual(3);
    const parsed = lines.map((l) => JSON.parse(l) as { id?: unknown; error?: { code: number } });
    expect(parsed[0]?.id).toBe(1);
    expect(parsed[1]?.id).toBe(2);
    expect(parsed[2]?.error?.code).toBe(-32700);
  });

  it('handles Content-Length framing', async () => {
    const { gate } = makeGate();
    const handler = createMcpHandler({
      gate,
      agentId: 'researcher-1',
      downstream: new InProcessDownstream({
        'web.search': { handler: defined(defaultTools['web.search']) },
      }),
    });
    const input = new PassThrough();
    const output = new PassThrough();
    const done = runStdioLoop(handler, input, output);
    const out = collect(output);
    const body = JSON.stringify({ jsonrpc: '2.0', id: 7, method: 'ping' });
    input.write(`Content-Length: ${Buffer.byteLength(body, 'utf8')}\r\n\r\n${body}`);
    input.end();
    await done;
    output.end();
    const text = await out;
    expect(text).toContain('Content-Length:');
    expect(text).toContain('"id":7');
  });
});
