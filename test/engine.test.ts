import { describe, expect, it } from 'vitest';
import { AgentGateError, ErrorCode } from '../src/errors.js';
import { parsePolicy } from '../src/policy.js';
import { AgentGate, MemoryAuditLog } from '../src/index.js';
import { defaultTools, makeGate, researchCrewPolicy } from './helpers.js';

describe('authorization engine', () => {
  it('allows a listed tool and records an audit event', async () => {
    const { gate, audit } = makeGate();
    const decision = await gate.authorize({
      agentId: 'researcher-1',
      tool: 'web.search',
      args: { query: 'mcp security' },
    });
    expect(decision.effect).toBe('allow');
    expect(decision.code).toBe('OK');
    const events = await audit.list();
    expect(events).toHaveLength(1);
    expect(events[0]?.decision).toBe('allow');
    expect(events[0]?.cost).toBe(0.01);
  });

  it('denies an unknown agent, an unlisted tool, and a denied override', async () => {
    const { gate } = makeGate();
    await expect(
      gate.authorize({ agentId: 'ghost', tool: 'web.search', args: { query: 'x' } }),
    ).rejects.toMatchObject({ code: ErrorCode.UNKNOWN_AGENT });
    await expect(
      gate.authorize({
        agentId: 'researcher-1',
        tool: 'email.send',
        args: { to: 'a@b.c', subject: 's', body: 'b' },
      }),
    ).rejects.toMatchObject({ code: ErrorCode.UNKNOWN_TOOL });
    await expect(
      gate.authorize({
        agentId: 'writer-1',
        tool: 'web.fetch',
        args: { url: 'https://example.com' },
      }),
    ).rejects.toMatchObject({ code: ErrorCode.POLICY_DENIED });
  });

  it('enforces argument constraints', async () => {
    const { gate } = makeGate();
    await expect(
      gate.authorize({ agentId: 'researcher-1', tool: 'web.search', args: { query: '' } }),
    ).rejects.toMatchObject({ code: ErrorCode.ARGUMENT_CONSTRAINT });
    await expect(
      gate.authorize({
        agentId: 'researcher-1',
        tool: 'web.search',
        args: { query: 'ok', unexpected: true },
      }),
    ).rejects.toMatchObject({ code: ErrorCode.ARGUMENT_CONSTRAINT });
  });

  it('enforces agent rate limits and does not charge a denied call against budget', async () => {
    const policy = parsePolicy(
      researchCrewPolicy({
        agents: {
          'researcher-1': {
            role: 'researcher',
            limits: { rate: { windowMs: 60_000, maxCalls: 2 }, budget: { maxCost: 5 } },
          },
          'writer-1': { role: 'researcher' },
          'publisher-1': { role: 'publisher' },
          'admin-1': { role: 'admin' },
        },
      }),
    );
    const { gate } = makeGate({ policy });
    await gate.authorize({ agentId: 'researcher-1', tool: 'web.search', args: { query: 'one' } });
    await gate.authorize({ agentId: 'researcher-1', tool: 'web.search', args: { query: 'two' } });
    await expect(
      gate.authorize({ agentId: 'researcher-1', tool: 'web.search', args: { query: 'three' } }),
    ).rejects.toMatchObject({ code: ErrorCode.RATE_LIMIT });
    expect(gate.spent('researcher-1')).toBeCloseTo(0.02);
  });

  it('enforces budgets using fixed and argument-derived cost', async () => {
    const policy = parsePolicy({
      version: 1,
      agents: {
        paid: {
          limits: { budget: { maxCost: 1 } },
          tools: {
            complete: {
              effect: 'allow',
              cost: 0.5,
              costFromArg: { path: 'tokens', multiplier: 0.01 },
            },
          },
        },
      },
    });
    const { gate } = makeGate({ policy, tools: { complete: () => 'ok' } });
    await gate.authorize({ agentId: 'paid', tool: 'complete', args: { tokens: 40 } }); // 0.5 + 0.4
    await expect(
      gate.authorize({ agentId: 'paid', tool: 'complete', args: { tokens: 20 } }),
    ).rejects.toMatchObject({ code: ErrorCode.BUDGET_EXCEEDED });
    expect(gate.spent('paid')).toBeCloseTo(0.9);
  });

  it('requires approval and denies when the hook declines, times out, or throws', async () => {
    const { gate } = makeGate({ approve: false });
    await expect(
      gate.authorize({
        agentId: 'publisher-1',
        tool: 'email.send',
        args: { to: 'ed@company.example', subject: 's', body: 'hello' },
      }),
    ).rejects.toMatchObject({ code: ErrorCode.APPROVAL_DENIED });

    const hanging = new AgentGate({
      policy: researchCrewPolicy(),
      audit: new MemoryAuditLog(),
      tools: defaultTools,
      approvalTimeoutMs: 20,
      approvalHook: () => new Promise(() => undefined),
    });
    await expect(
      hanging.authorize({
        agentId: 'publisher-1',
        tool: 'email.send',
        args: { to: 'ed@company.example', subject: 's', body: 'hello' },
      }),
    ).rejects.toMatchObject({ code: ErrorCode.APPROVAL_TIMEOUT });

    const exploding = new AgentGate({
      policy: researchCrewPolicy(),
      audit: new MemoryAuditLog(),
      tools: defaultTools,
      approvalHook: () => Promise.reject(new Error('hook exploded')),
    });
    await expect(
      exploding.authorize({
        agentId: 'publisher-1',
        tool: 'email.send',
        args: { to: 'ed@company.example', subject: 's', body: 'hello' },
      }),
    ).rejects.toMatchObject({ code: ErrorCode.APPROVAL_DENIED });

    const { gate: throwing } = makeGate();
    await expect(
      throwing.authorize({
        agentId: 'publisher-1',
        tool: 'email.send',
        args: { to: 'ed@company.example', subject: 's', body: 'hello' },
      }),
    ).rejects.toMatchObject({ code: ErrorCode.APPROVAL_DENIED });
  });

  it('allows an approved call and records the approver', async () => {
    const { gate, audit } = makeGate({ approve: true });
    const decision = await gate.authorize({
      agentId: 'publisher-1',
      tool: 'email.send',
      args: { to: 'ed@company.example', subject: 's', body: 'hello' },
    });
    expect(decision.effect).toBe('allow');
    expect(decision.requiredApproval).toBe(true);
    expect(decision.approver).toBe('tester');
    expect((await audit.list())[0]?.approver).toBe('tester');
  });

  it('does not consume budget or rate quota for denied calls', async () => {
    const { gate } = makeGate();
    try {
      await gate.authorize({ agentId: 'researcher-1', tool: 'web.search', args: { query: '' } });
    } catch (err) {
      expect(err).toBeInstanceOf(AgentGateError);
    }
    expect(gate.spent('researcher-1')).toBe(0);
    const ok = await gate.authorize({
      agentId: 'researcher-1',
      tool: 'web.search',
      args: { query: 'ok' },
    });
    expect(ok.effect).toBe('allow');
  });
});
