import { describe, expect, it } from 'vitest';
import { createMcpHandler, InProcessDownstream } from '../src/mcp/handler.js';
import { defaultTools, defined, makeGate } from './helpers.js';

describe('MCP proxy handler', () => {
  function setup() {
    const { gate } = makeGate();
    const downstream = new InProcessDownstream({
      'web.search': { description: 'search', handler: defined(defaultTools['web.search']) },
      'web.fetch': { description: 'fetch', handler: defined(defaultTools['web.fetch']) },
      'email.send': { description: 'email', handler: defined(defaultTools['email.send']) },
    });
    const researcher = createMcpHandler({
      gate,
      agentId: 'researcher-1',
      downstream,
    });
    return { gate, downstream, researcher };
  }

  it('initializes and lists only tools the agent may use', async () => {
    const { researcher } = setup();
    const init = await researcher({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    expect(init && 'result' in init).toBe(true);
    const listed = await researcher({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    expect(listed && 'result' in listed).toBe(true);
    if (listed && 'result' in listed) {
      const names = (listed.result as { tools: { name: string }[] }).tools.map((t) => t.name);
      expect(names).toContain('web.search');
      expect(names).toContain('web.fetch');
      expect(names).not.toContain('email.send');
    }
  });

  it('forwards an allowed tools/call and rejects a denied one', async () => {
    const { researcher } = setup();
    const ok = await researcher({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'web.search', arguments: { query: 'mcp' } },
    });
    expect(ok && 'result' in ok).toBe(true);

    const denied = await researcher({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: {
        name: 'email.send',
        arguments: { to: 'x@company.example', subject: 's', body: 'b' },
      },
    });
    expect(denied && 'error' in denied).toBe(true);
    if (denied && 'error' in denied) {
      expect(denied.error.code).toBe(-32001);
    }
  });

  it('returns method-not-found for unknown methods and ignores notifications', async () => {
    const { researcher } = setup();
    const missing = await researcher({ jsonrpc: '2.0', id: 5, method: 'resources/list' });
    expect(missing && 'error' in missing && missing.error.code).toBe(-32601);
    const note = await researcher({ jsonrpc: '2.0', method: 'notifications/initialized' });
    expect(note).toBeUndefined();
  });
});
