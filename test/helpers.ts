import { AgentGate } from '../src/gate.js';
import { MemoryAuditLog } from '../src/audit.js';
import { FrozenClock } from '../src/clock.js';
import type { Policy, ToolHandler } from '../src/types.js';

export const START = Date.parse('2026-11-21T10:00:00.000Z');

export function defined<T>(value: T | undefined, message = 'expected a defined value'): T {
  if (value === undefined) throw new Error(message);
  return value;
}

export function researchCrewPolicy(overrides?: Partial<Policy>): Policy {
  const policy: Policy = {
    version: 1,
    defaultEffect: 'deny',
    redaction: { additionalKeys: ['ssn'] },
    roles: {
      researcher: {
        limits: {
          rate: { windowMs: 60_000, maxCalls: 20 },
          budget: { maxCost: 5, currency: 'usd' },
        },
        tools: {
          'web.search': {
            effect: 'allow',
            sourceClass: 'untrusted',
            cost: 0.01,
            args: {
              type: 'object',
              required: ['query'],
              properties: {
                query: { type: 'string', minLength: 1, maxLength: 500 },
              },
            },
          },
          'web.fetch': {
            effect: 'allow',
            sourceClass: 'untrusted',
            sinkClass: 'network',
            taint: { onTainted: 'deny' },
            cost: 0.02,
            args: {
              type: 'object',
              required: ['url'],
              properties: {
                url: {
                  type: 'string',
                  pattern: '^https://',
                  denyPattern:
                    'localhost|127\\.0\\.0\\.1|0\\.0\\.0\\.0|169\\.254\\.|metadata\\.google\\.internal|10\\.|192\\.168\\.|::1|file:',
                  maxLength: 2000,
                },
              },
            },
          },
          'notes.write': {
            effect: 'allow',
            sinkClass: 'fs-write',
            taint: { onTainted: 'allow' },
            args: {
              type: 'object',
              required: ['path', 'body'],
              properties: {
                path: { type: 'string', pattern: '^notes/', denyPattern: '\\.\\.' },
                body: { type: 'string', maxLength: 20_000 },
              },
            },
          },
        },
      },
      publisher: {
        limits: {
          rate: { windowMs: 60_000, maxCalls: 5 },
          budget: { maxCost: 2, currency: 'usd' },
        },
        tools: {
          'email.send': {
            effect: 'approve',
            sinkClass: 'exfiltration',
            taint: { onTainted: 'deny' },
            cost: 0.1,
            args: {
              type: 'object',
              required: ['to', 'subject', 'body'],
              properties: {
                to: { type: 'string', pattern: '@company\\.example$' },
                subject: { type: 'string', maxLength: 200 },
                body: { type: 'string', maxLength: 8000 },
              },
            },
          },
          'notes.write': {
            effect: 'allow',
            sinkClass: 'fs-write',
            taint: { onTainted: 'allow' },
            args: {
              type: 'object',
              required: ['path', 'body'],
              properties: {
                path: { type: 'string', pattern: '^notes/', denyPattern: '\\.\\.' },
                body: { type: 'string', maxLength: 20_000 },
              },
            },
          },
        },
      },
      admin: {
        tools: {
          'email.send': {
            effect: 'allow',
            sinkClass: 'exfiltration',
            taint: { onTainted: 'deny' },
            args: {
              type: 'object',
              required: ['to', 'subject', 'body'],
              additionalProperties: true,
              properties: {
                to: { type: 'string' },
                subject: { type: 'string' },
                body: { type: 'string' },
              },
            },
          },
        },
      },
    },
    agents: {
      'researcher-1': { role: 'researcher' },
      'writer-1': {
        role: 'researcher',
        tools: {
          'web.fetch': { effect: 'deny' },
          'email.send': { effect: 'deny' },
        },
      },
      'publisher-1': { role: 'publisher' },
      'admin-1': { role: 'admin' },
    },
  };
  return { ...policy, ...overrides, agents: overrides?.agents ?? policy.agents };
}

export const defaultTools: Record<string, ToolHandler> = {
  'web.search': (args) => ({ hits: [`results for ${String(args.query)}`] }),
  'web.fetch': (args) => `page-at:${String(args.url)}`,
  'notes.write': (args) => ({ wrote: args.path }),
  'email.send': (args) => ({ sent: true, to: args.to }),
};

export function makeGate(options?: {
  policy?: Policy;
  tools?: Record<string, ToolHandler>;
  approve?: boolean | ((req: { tool: string }) => boolean);
  timeoutMs?: number;
  clock?: FrozenClock;
}): { gate: AgentGate; clock: FrozenClock; audit: MemoryAuditLog } {
  const clock = options?.clock ?? new FrozenClock(START);
  const audit = new MemoryAuditLog();
  const gate = new AgentGate({
    policy: options?.policy ?? researchCrewPolicy(),
    audit,
    clock,
    tools: options?.tools ?? defaultTools,
    approvalTimeoutMs: options?.timeoutMs ?? 200,
    ...(options?.approve !== undefined
      ? {
          approvalHook: (req) => {
            let approved = false;
            if (typeof options.approve === 'function') {
              approved = options.approve(req);
            } else if (options.approve) {
              approved = true;
            }
            return Promise.resolve({ approved, reason: 'test hook', approver: 'tester' });
          },
        }
      : {}),
  });
  return { gate, clock, audit };
}
