import { mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { AgentGateError, ErrorCode } from '../src/errors.js';
import { loadPolicyFile, parsePolicy, resolveAgent } from '../src/policy.js';
import { researchCrewPolicy } from './helpers.js';

describe('policy loader', () => {
  it('parses and freezes a valid policy', () => {
    const policy = parsePolicy(researchCrewPolicy());
    expect(policy.version).toBe(1);
    expect(Object.isFrozen(policy)).toBe(true);
    expect(() => {
      (policy as { defaultEffect?: string }).defaultEffect = 'allow';
    }).toThrow();
  });

  it('rejects an empty agent list', () => {
    expect(() => parsePolicy({ version: 1, agents: {} })).toThrow(AgentGateError);
  });

  it('rejects an unknown role reference at load time', () => {
    expect(() => parsePolicy({ version: 1, agents: { a: { role: 'missing' } } })).toThrow(
      /unknown role/,
    );
  });

  it('rejects unsafe nested-quantifier patterns', () => {
    expect(() =>
      parsePolicy({
        version: 1,
        agents: {
          a: {
            tools: {
              t: {
                effect: 'allow',
                args: {
                  type: 'object',
                  properties: { q: { type: 'string', pattern: '(a+)+' } },
                },
              },
            },
          },
        },
      }),
    ).toThrow(AgentGateError);
  });

  it('rejects invalid tool names', () => {
    expect(() =>
      parsePolicy({
        version: 1,
        agents: { a: { tools: { 'email.send ': { effect: 'allow' } } } },
      }),
    ).toThrow(/Invalid tool name/);
  });

  it('merges role and agent tools, with agent rules winning', () => {
    const resolved = resolveAgent(parsePolicy(researchCrewPolicy()), 'writer-1');
    expect(resolved.tools['web.fetch']?.effect).toBe('deny');
    expect(resolved.tools['web.search']?.effect).toBe('allow');
  });

  it('tightens agent limits against the role', () => {
    const policy = parsePolicy(
      researchCrewPolicy({
        agents: {
          'researcher-1': {
            role: 'researcher',
            limits: { rate: { windowMs: 10_000, maxCalls: 3 }, budget: { maxCost: 1 } },
          },
          'writer-1': { role: 'researcher' },
          'publisher-1': { role: 'publisher' },
          'admin-1': { role: 'admin' },
        },
      }),
    );
    const resolved = resolveAgent(policy, 'researcher-1');
    expect(resolved.limits.rate?.maxCalls).toBe(3);
    expect(resolved.limits.rate?.windowMs).toBe(10_000);
    expect(resolved.limits.budget?.maxCost).toBe(1);
  });

  it('loads a policy from disk', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'agentgate-'));
    const path = join(dir, 'policy.json');
    await writeFile(path, JSON.stringify(researchCrewPolicy()));
    const loaded = await loadPolicyFile(path);
    expect(loaded.agents['researcher-1']).toBeDefined();
  });

  it('fails clearly on missing or invalid files', async () => {
    await expect(loadPolicyFile('/tmp/does-not-exist-agentgate.json')).rejects.toMatchObject({
      code: ErrorCode.POLICY_INVALID,
    });
    const dir = await mkdtemp(join(tmpdir(), 'agentgate-'));
    const path = join(dir, 'bad.json');
    await writeFile(path, '{not json');
    await expect(loadPolicyFile(path)).rejects.toMatchObject({ code: ErrorCode.POLICY_INVALID });
  });
});
