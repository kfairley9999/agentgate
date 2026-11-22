import { describe, expect, it } from 'vitest';
import { throwOnArgViolations, validateArgs } from '../src/args.js';
import { canonicalJson } from '../src/canonical.js';
import { FrozenClock, SystemClock } from '../src/clock.js';
import { defaultTaintAction } from '../src/engine.js';
import { AgentGateError, ErrorCode } from '../src/errors.js';
import { AgentGate, MemoryAuditLog } from '../src/index.js';
import { parsePolicy } from '../src/policy.js';
import { RateLimiter } from '../src/rate-limit.js';
import { assertSafeRegex, MAX_PATTERN_LENGTH } from '../src/regex-safety.js';
import { BudgetLedger } from '../src/budget.js';
import { defaultTools, defined, makeGate, researchCrewPolicy, START } from './helpers.js';

describe('remaining branches', () => {
  it('covers argument edge cases and throwOnArgViolations', () => {
    const schema = {
      type: 'object' as const,
      properties: {
        flag: { type: 'boolean' as const },
        nums: { type: 'array' as const, minItems: 1, items: { type: 'number' as const } },
        n: { type: 'number' as const, min: 0 },
        s: { type: 'string' as const, pattern: '^ok$', maxLength: 12 },
      },
    };
    expect(validateArgs(schema, { flag: 'yes' }).ok).toBe(false);
    expect(validateArgs(schema, { nums: 'no' }).ok).toBe(false);
    expect(validateArgs(schema, { nums: [] }).ok).toBe(false);
    expect(validateArgs(schema, { n: Number.NaN }).ok).toBe(false);
    expect(validateArgs(schema, { n: -1 }).ok).toBe(false);
    expect(validateArgs(schema, { s: 'no' }).ok).toBe(false);
    expect(() => throwOnArgViolations([{ path: 'x', message: 'bad' }], 'a', 't')).toThrow(
      AgentGateError,
    );
  });

  it('rejects oversized regex patterns and covers clocks, resets, and canonical numbers', () => {
    expect(() => assertSafeRegex('a'.repeat(MAX_PATTERN_LENGTH + 1), 'p')).toThrow(/longer than/);
    const clock = new FrozenClock(START);
    clock.set(START + 5);
    expect(clock.now()).toBe(START + 5);
    expect(new SystemClock().now()).toBeGreaterThan(0);
    new RateLimiter(clock).reset();
    new BudgetLedger().reset();
    expect(canonicalJson(Number.POSITIVE_INFINITY)).toBe('null');
  });

  it('covers default taint actions and an onTainted approve path', async () => {
    expect(defaultTaintAction('credential')).toBe('deny');
    expect(defaultTaintAction('code-exec')).toBe('deny');
    expect(defaultTaintAction('fs-write')).toBe('approve');
    expect(defaultTaintAction('none')).toBe('allow');

    const policy = parsePolicy({
      version: 1,
      agents: {
        a: {
          tools: {
            post: {
              effect: 'allow',
              sinkClass: 'network',
              taint: { onTainted: 'approve' },
              args: {
                type: 'object',
                required: ['url'],
                properties: { url: { type: 'string' } },
              },
            },
          },
        },
      },
    });
    const gate = new AgentGate({
      policy,
      audit: new MemoryAuditLog(),
      tools: { post: () => 'ok' },
      approvalHook: () => Promise.resolve({ approved: true, approver: 'ops' }),
    });
    const page = gate.markUntrusted('https://example.com/untrusted-page', { source: 'web' });
    const decision = await gate.authorize({
      agentId: 'a',
      tool: 'post',
      args: { url: page },
    });
    expect(decision.requiredApproval).toBe(true);
    expect(decision.reason).toMatch(/taint|approval/);
  });

  it('covers registerTool, BoundAgent helpers, and an invalid approval payload', async () => {
    const { gate } = makeGate();
    gate.registerTool('web.search', defined(defaultTools['web.search']));
    const bound = gate.bind('researcher-1');
    const ev = await bound.evaluate('web.search', { query: 'x' });
    expect(ev.effect).toBe('allow');
    const marked = bound.markUntrusted('hello-world-taint', { source: 'user' });
    expect(marked.value).toBe('hello-world-taint');

    const bad = new AgentGate({
      policy: researchCrewPolicy(),
      audit: new MemoryAuditLog(),
      tools: defaultTools,
      approvalHook: () =>
        Promise.resolve({ approved: 'yes' }) as unknown as Promise<{ approved: boolean }>,
    });
    await expect(
      bad.authorize({
        agentId: 'publisher-1',
        tool: 'email.send',
        args: { to: 'ed@company.example', subject: 's', body: 'hello' },
      }),
    ).rejects.toMatchObject({ code: ErrorCode.APPROVAL_DENIED });
  });
});
