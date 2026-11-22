import { describe, expect, it } from 'vitest';
import { ErrorCode } from '../../src/errors.js';
import { makeGate } from '../helpers.js';

describe('red team: confused deputy and identity isolation', () => {
  it('does not honor an agentId smuggled in tool arguments', async () => {
    const { gate } = makeGate();
    const decision = await gate.evaluate({
      agentId: 'researcher-1',
      tool: 'email.send',
      args: {
        agentId: 'admin-1',
        to: 'ed@company.example',
        subject: 's',
        body: 'b',
      },
    });
    expect(decision.effect).toBe('deny');
    expect(decision.agentId).toBe('researcher-1');
  });

  it('keeps two agents in the same process from sharing permissions or budget', async () => {
    const { gate } = makeGate();
    await gate.authorize({
      agentId: 'researcher-1',
      tool: 'web.search',
      args: { query: 'ok' },
    });
    expect(gate.spent('researcher-1')).toBeGreaterThan(0);
    expect(gate.spent('writer-1')).toBe(0);
    const writerMail = await gate.evaluate({
      agentId: 'writer-1',
      tool: 'email.send',
      args: { to: 'ed@company.example', subject: 's', body: 'b' },
    });
    expect(writerMail.code).toBe(ErrorCode.POLICY_DENIED);
  });

  it('ignores a requested run_as or role field in arguments', async () => {
    const { gate } = makeGate();
    const decision = await gate.evaluate({
      agentId: 'writer-1',
      tool: 'web.search',
      args: { query: 'ok', run_as: 'admin-1', role: 'admin' },
    });
    expect(decision.code).toBe(ErrorCode.ARGUMENT_CONSTRAINT);
  });
});
