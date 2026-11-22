import { describe, expect, it } from 'vitest';
import { AgentGateError, ErrorCode } from '../src/errors.js';
import { isTainted } from '../src/taint.js';
import { defaultTools, makeGate } from './helpers.js';

describe('AgentGate library API', () => {
  it('invokes a registered tool and taints untrusted sources', async () => {
    const { gate } = makeGate();
    const result = await gate.invoke({
      agentId: 'researcher-1',
      tool: 'web.search',
      args: { query: 'agent permissions' },
    });
    expect(isTainted(result.value)).toBe(true);
    expect(result.decision.effect).toBe('allow');
  });

  it('binds an agent so the identity cannot be swapped at call time', async () => {
    const { gate } = makeGate();
    const researcher = gate.bind('researcher-1');
    const writer = gate.bind('writer-1');
    await expect(writer.invoke('web.fetch', { url: 'https://example.com' })).rejects.toMatchObject({
      code: ErrorCode.POLICY_DENIED,
    });
    const result = await researcher.invoke('web.search', { query: 'ok' });
    expect(result.decision.agentId).toBe('researcher-1');
  });

  it('refuses to bind an unknown agent', () => {
    const { gate } = makeGate();
    expect(() => gate.bind('nope')).toThrow(AgentGateError);
  });

  it('evaluate returns a deny decision without throwing', async () => {
    const { gate, audit } = makeGate();
    const decision = await gate.evaluate({
      agentId: 'researcher-1',
      tool: 'email.send',
      args: { to: 'x@company.example', subject: 's', body: 'b' },
    });
    expect(decision.effect).toBe('deny');
    expect(decision.code).toBe(ErrorCode.UNKNOWN_TOOL);
    expect((await audit.list()).some((e) => e.decision === 'deny')).toBe(true);
  });

  it('wraps a throwing tool in TOOL_ERROR', async () => {
    const { gate } = makeGate({
      tools: {
        ...defaultTools,
        'web.search': () => {
          throw new Error('downstream down');
        },
      },
    });
    await expect(
      gate.invoke({ agentId: 'researcher-1', tool: 'web.search', args: { query: 'x' } }),
    ).rejects.toMatchObject({ code: ErrorCode.TOOL_ERROR });
  });

  it('toolAccess is a side-effect-free policy lookup', () => {
    const { gate } = makeGate();
    expect(gate.toolAccess('researcher-1', 'web.search')).toBe('allow');
    expect(gate.toolAccess('publisher-1', 'email.send')).toBe('approve');
    expect(gate.toolAccess('researcher-1', 'email.send')).toBe('deny');
    expect(gate.spent('researcher-1')).toBe(0);
  });
});
