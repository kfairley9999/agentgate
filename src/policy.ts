import { readFile } from 'node:fs/promises';
import { z } from 'zod';
import { AgentGateError, ErrorCode } from './errors.js';
import { assertSafeRegex } from './regex-safety.js';
import type { ArgSchema, Limits, Policy, ResolvedAgent, ToolRule } from './types.js';

const RateSchema = z.object({
  windowMs: z.number().positive(),
  maxCalls: z.number().int().nonnegative(),
});

const BudgetSchema = z.object({
  maxCost: z.number().nonnegative(),
  currency: z.string().min(1).max(16).optional(),
});

const LimitsSchema = z.object({
  rate: RateSchema.optional(),
  budget: BudgetSchema.optional(),
});

const CostFromArgSchema = z.object({
  path: z.string().min(1).max(200),
  multiplier: z.number(),
});

const TaintRuleSchema = z.object({
  onTainted: z.enum(['deny', 'approve', 'allow']).optional(),
});

const ArgSchemaSchema: z.ZodType = z.lazy(() =>
  z.discriminatedUnion('type', [
    z.object({
      type: z.literal('string'),
      minLength: z.number().int().nonnegative().optional(),
      maxLength: z.number().int().nonnegative().optional(),
      pattern: z.string().optional(),
      denyPattern: z.string().optional(),
      enum: z.array(z.string()).optional(),
    }),
    z.object({
      type: z.enum(['number', 'integer']),
      min: z.number().optional(),
      max: z.number().optional(),
    }),
    z.object({
      type: z.literal('boolean'),
    }),
    z.object({
      type: z.literal('array'),
      items: ArgSchemaSchema.optional(),
      minItems: z.number().int().nonnegative().optional(),
      maxItems: z.number().int().nonnegative().optional(),
    }),
    z.object({
      type: z.literal('object'),
      properties: z.record(z.string(), ArgSchemaSchema).optional(),
      required: z.array(z.string()).optional(),
      additionalProperties: z.boolean().optional(),
    }),
  ]),
);

const ObjectArgSchemaSchema = z.object({
  type: z.literal('object'),
  properties: z.record(z.string(), ArgSchemaSchema).optional(),
  required: z.array(z.string()).optional(),
  additionalProperties: z.boolean().optional(),
});

const ToolRuleSchema = z.object({
  effect: z.enum(['allow', 'deny', 'approve']),
  args: ObjectArgSchemaSchema.optional(),
  cost: z.number().nonnegative().optional(),
  costFromArg: CostFromArgSchema.optional(),
  sinkClass: z
    .enum(['none', 'network', 'exfiltration', 'credential', 'code-exec', 'fs-write'])
    .optional(),
  sourceClass: z.enum(['trusted', 'untrusted']).optional(),
  taint: TaintRuleSchema.optional(),
  rate: RateSchema.optional(),
});

const RolePolicySchema = z.object({
  tools: z.record(z.string(), ToolRuleSchema),
  limits: LimitsSchema.optional(),
});

const AgentPolicySchema = z.object({
  role: z.string().min(1).optional(),
  tools: z.record(z.string(), ToolRuleSchema).optional(),
  limits: LimitsSchema.optional(),
});

const PolicySchema = z.object({
  version: z.literal(1),
  defaultEffect: z.enum(['deny', 'allow']).optional(),
  roles: z.record(z.string(), RolePolicySchema).optional(),
  agents: z.record(z.string(), AgentPolicySchema),
  redaction: z
    .object({
      additionalKeys: z.array(z.string()).optional(),
    })
    .optional(),
});

export function parsePolicy(input: unknown): Policy {
  const parsed = PolicySchema.safeParse(input);
  if (!parsed.success) {
    throw new AgentGateError(
      ErrorCode.POLICY_INVALID,
      `Invalid policy: ${parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ')}`,
      { details: { issues: parsed.error.issues } },
    );
  }
  const policy = parsed.data as Policy;
  if (Object.keys(policy.agents).length === 0) {
    throw new AgentGateError(ErrorCode.POLICY_INVALID, 'Policy must declare at least one agent');
  }
  assertToolNames(policy);
  assertRegexes(policy);
  assertRoleRefs(policy);
  return deepFreeze(policy);
}

export async function loadPolicyFile(path: string): Promise<Policy> {
  let raw: string;
  try {
    raw = await readFile(path, 'utf8');
  } catch (cause) {
    throw new AgentGateError(ErrorCode.POLICY_INVALID, `Cannot read policy file ${path}`, {
      cause,
    });
  }
  let json: unknown;
  try {
    json = JSON.parse(raw) as unknown;
  } catch (cause) {
    throw new AgentGateError(ErrorCode.POLICY_INVALID, `Policy file ${path} is not valid JSON`, {
      cause,
    });
  }
  return parsePolicy(json);
}

export function resolveAgent(policy: Policy, agentId: string): ResolvedAgent {
  const agent = policy.agents[agentId];
  if (!agent) {
    throw new AgentGateError(ErrorCode.UNKNOWN_AGENT, `Unknown agent "${agentId}"`, { agentId });
  }
  const roleName = agent.role;
  const role = roleName !== undefined ? policy.roles?.[roleName] : undefined;
  if (roleName !== undefined && !role) {
    throw new AgentGateError(
      ErrorCode.POLICY_INVALID,
      `Agent "${agentId}" references unknown role "${roleName}"`,
      { agentId },
    );
  }
  const tools: Record<string, ToolRule> = { ...(role?.tools ?? {}), ...(agent.tools ?? {}) };
  return {
    agentId,
    role: roleName,
    tools,
    limits: tightenLimits(role?.limits, agent.limits),
    defaultEffect: policy.defaultEffect ?? 'deny',
  };
}

export function resolveToolRule(resolved: ResolvedAgent, tool: string): ToolRule | undefined {
  return resolved.tools[tool];
}

function tightenLimits(role?: Limits, agent?: Limits): Limits {
  const rate = tighterRate(role?.rate, agent?.rate);
  const budget = tighterBudget(role?.budget, agent?.budget);
  const limits: Limits = {};
  if (rate) limits.rate = rate;
  if (budget) limits.budget = budget;
  return limits;
}

function tighterRate(a?: Limits['rate'], b?: Limits['rate']): Limits['rate'] | undefined {
  if (!a) return b;
  if (!b) return a;
  return {
    windowMs: Math.min(a.windowMs, b.windowMs),
    maxCalls: Math.min(a.maxCalls, b.maxCalls),
  };
}

function tighterBudget(a?: Limits['budget'], b?: Limits['budget']): Limits['budget'] | undefined {
  if (!a) return b;
  if (!b) return a;
  const currency = b.currency ?? a.currency;
  const out: NonNullable<Limits['budget']> = { maxCost: Math.min(a.maxCost, b.maxCost) };
  if (currency !== undefined) out.currency = currency;
  return out;
}

function assertToolNames(policy: Policy): void {
  const visit = (tools: Record<string, ToolRule>): void => {
    for (const name of Object.keys(tools)) {
      if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(name)) {
        throw new AgentGateError(
          ErrorCode.POLICY_INVALID,
          `Invalid tool name "${name}". Use letters, digits, dot, underscore, or hyphen, starting with a letter or digit.`,
        );
      }
    }
  };
  for (const role of Object.values(policy.roles ?? {})) visit(role.tools);
  for (const agent of Object.values(policy.agents)) {
    if (agent.tools) visit(agent.tools);
  }
}

function assertRoleRefs(policy: Policy): void {
  for (const [id, agent] of Object.entries(policy.agents)) {
    if (agent.role !== undefined && policy.roles?.[agent.role] === undefined) {
      throw new AgentGateError(
        ErrorCode.POLICY_INVALID,
        `Agent "${id}" references unknown role "${agent.role}"`,
      );
    }
  }
}

function assertRegexes(policy: Policy): void {
  const visitRule = (tool: string, rule: ToolRule): void => {
    if (rule.args) visitSchema(rule.args, `tools.${tool}.args`);
  };
  for (const [roleName, role] of Object.entries(policy.roles ?? {})) {
    for (const [tool, rule] of Object.entries(role.tools)) {
      visitRule(`${roleName}.${tool}`, rule);
    }
  }
  for (const [id, agent] of Object.entries(policy.agents)) {
    for (const [tool, rule] of Object.entries(agent.tools ?? {})) {
      visitRule(`${id}.${tool}`, rule);
    }
  }
}

function visitSchema(schema: ArgSchema, label: string): void {
  if (schema.type === 'string') {
    try {
      if (schema.pattern !== undefined) assertSafeRegex(schema.pattern, `${label}.pattern`);
      if (schema.denyPattern !== undefined) {
        assertSafeRegex(schema.denyPattern, `${label}.denyPattern`);
      }
    } catch (cause) {
      throw new AgentGateError(
        ErrorCode.POLICY_INVALID,
        cause instanceof Error ? cause.message : `Unsafe regular expression in ${label}`,
        { cause },
      );
    }
    // Also confirm they compile.
    try {
      if (schema.pattern !== undefined) new RegExp(schema.pattern, 'u');
      if (schema.denyPattern !== undefined) new RegExp(schema.denyPattern, 'u');
    } catch (cause) {
      throw new AgentGateError(ErrorCode.POLICY_INVALID, `Invalid regular expression in ${label}`, {
        cause,
      });
    }
  } else if (schema.type === 'array' && schema.items) {
    visitSchema(schema.items, `${label}.items`);
  } else if (schema.type === 'object') {
    for (const [key, child] of Object.entries(schema.properties ?? {})) {
      visitSchema(child, `${label}.${key}`);
    }
  }
}

function deepFreeze<T>(value: T): T {
  if (value === null || typeof value !== 'object' || Object.isFrozen(value)) return value;
  Object.freeze(value);
  if (Array.isArray(value)) {
    for (const item of value) deepFreeze(item);
  } else {
    for (const item of Object.values(value as Record<string, unknown>)) {
      deepFreeze(item);
    }
  }
  return value;
}

export { PolicySchema };
