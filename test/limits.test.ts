import { describe, expect, it } from 'vitest';
import { FrozenClock } from '../src/clock.js';
import { BudgetLedger, computeCost } from '../src/budget.js';
import { RateLimiter, agentRateKey } from '../src/rate-limit.js';
import { ErrorCode } from '../src/errors.js';
import { makeGate, START } from './helpers.js';
import { parsePolicy } from '../src/policy.js';

describe('rate limits and budgets', () => {
  it('expires hits once the window has passed', () => {
    const clock = new FrozenClock(START);
    const limiter = new RateLimiter(clock);
    const key = agentRateKey('a');
    const cfg = { windowMs: 1000, maxCalls: 1 };
    expect(limiter.wouldExceed(key, cfg)).toBe(false);
    limiter.record(key, cfg.windowMs);
    expect(limiter.wouldExceed(key, cfg)).toBe(true);
    clock.advance(1000);
    expect(limiter.wouldExceed(key, cfg)).toBe(false);
  });

  it('computes cost from a dotted argument path and ignores junk', () => {
    expect(computeCost(1, { path: 'n.tokens', multiplier: 0.5 }, { n: { tokens: 4 } })).toBe(3);
    expect(computeCost(1, { path: 'n.tokens', multiplier: 0.5 }, { n: 'nope' })).toBe(1);
    expect(computeCost(-5, undefined, {})).toBe(0);
    expect(new BudgetLedger().remaining('a', 10)).toBe(10);
  });

  it('enforces a per-tool rate limit separately from the agent limit', async () => {
    const policy = parsePolicy({
      version: 1,
      agents: {
        a: {
          limits: { rate: { windowMs: 60_000, maxCalls: 10 } },
          tools: {
            ping: { effect: 'allow', rate: { windowMs: 60_000, maxCalls: 1 } },
          },
        },
      },
    });
    const { gate } = makeGate({ policy, tools: { ping: () => 'ok' } });
    await gate.authorize({ agentId: 'a', tool: 'ping', args: {} });
    await expect(gate.authorize({ agentId: 'a', tool: 'ping', args: {} })).rejects.toMatchObject({
      code: ErrorCode.RATE_LIMIT,
    });
  });

  it('uses defaultEffect allow only for unknown tools of a known agent', async () => {
    const policy = parsePolicy({
      version: 1,
      defaultEffect: 'allow',
      agents: { a: { tools: { ping: { effect: 'allow' } } } },
    });
    const { gate } = makeGate({ policy, tools: { ping: () => 1, other: () => 2 } });
    const decision = await gate.authorize({ agentId: 'a', tool: 'other', args: {} });
    expect(decision.reason).toBe('policy.default_allow');
    await expect(
      gate.authorize({ agentId: 'missing', tool: 'ping', args: {} }),
    ).rejects.toMatchObject({ code: ErrorCode.UNKNOWN_AGENT });
  });
});
