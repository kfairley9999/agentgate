import { randomUUID } from 'node:crypto';
import { requestApproval, DEFAULT_APPROVAL_TIMEOUT_MS } from './approval.js';
import { formatViolations, validateArgs } from './args.js';
import type { AuditLog } from './types.js';
import { computeCost, type BudgetLedger } from './budget.js';
import { AgentGateError, ErrorCode } from './errors.js';
import { resolveAgent, resolveToolRule } from './policy.js';
import { agentRateKey, toolRateKey, type RateLimiter } from './rate-limit.js';
import { redact } from './redaction.js';
import { unwrapValue, type TaintTracker } from './taint.js';
import type {
  ApprovalHook,
  Clock,
  Decision,
  Policy,
  ResolvedAgent,
  SinkClass,
  TaintAction,
  TaintTag,
  ToolRule,
} from './types.js';

export interface EngineDeps {
  policy: Policy;
  audit: AuditLog;
  taint: TaintTracker;
  rates: RateLimiter;
  budget: BudgetLedger;
  clock: Clock;
  approvalHook?: ApprovalHook;
  approvalTimeoutMs?: number;
}

export interface AuthorizeInput {
  agentId: string;
  tool: string;
  args?: unknown;
}

export async function evaluate(deps: EngineDeps, input: AuthorizeInput): Promise<Decision> {
  const started = deps.clock.now();
  try {
    const decision = await authorizeInner(deps, input);
    await writeAudit(deps, input, decision, started);
    return decision;
  } catch (err) {
    if (err instanceof AgentGateError && isDecisionError(err.code)) {
      const decision = errorToDecision(err, input);
      await writeAudit(deps, input, decision, started);
      return decision;
    }
    const wrapped =
      err instanceof AgentGateError
        ? err
        : new AgentGateError(ErrorCode.INTERNAL, 'Internal error during authorization', {
            agentId: input.agentId,
            tool: input.tool,
            cause: err,
          });
    const decision = errorToDecision(wrapped, input);
    await writeAudit(deps, input, decision, started);
    throw wrapped;
  }
}

export async function authorize(deps: EngineDeps, input: AuthorizeInput): Promise<Decision> {
  const decision = await evaluate(deps, input);
  if (decision.effect === 'deny') {
    throw new AgentGateError(
      decision.code === 'OK' ? ErrorCode.POLICY_DENIED : decision.code,
      decision.reason,
      {
        agentId: decision.agentId,
        tool: decision.tool,
      },
    );
  }
  return decision;
}

async function authorizeInner(deps: EngineDeps, input: AuthorizeInput): Promise<Decision> {
  const resolved = resolveAgent(deps.policy, input.agentId);
  const rule = resolveToolRule(resolved, input.tool);

  if (!rule) {
    if (resolved.defaultEffect === 'allow') {
      // Break-glass: still rate/budget-check at the agent level with zero cost.
      assertRate(deps, resolved, input.tool, undefined);
      return allowDecision(input, resolved, 0, 'policy.default_allow', false, []);
    }
    throw new AgentGateError(
      ErrorCode.UNKNOWN_TOOL,
      `Tool "${input.tool}" is not permitted for agent "${input.agentId}"`,
      { agentId: input.agentId, tool: input.tool },
    );
  }

  if (rule.effect === 'deny') {
    throw new AgentGateError(
      ErrorCode.POLICY_DENIED,
      `Policy denies tool "${input.tool}" for agent "${input.agentId}"`,
      { agentId: input.agentId, tool: input.tool },
    );
  }

  const unwrapped = unwrapValue(input.args ?? {});
  if (unwrapped === null || typeof unwrapped !== 'object' || Array.isArray(unwrapped)) {
    throw new AgentGateError(ErrorCode.ARGUMENT_CONSTRAINT, 'Tool arguments must be an object', {
      agentId: input.agentId,
      tool: input.tool,
    });
  }
  const plainArgs = unwrapped as Record<string, unknown>;

  if (rule.args) {
    const checked = validateArgs(rule.args, plainArgs);
    if (!checked.ok) {
      throw new AgentGateError(
        ErrorCode.ARGUMENT_CONSTRAINT,
        formatViolations(checked.violations),
        { agentId: input.agentId, tool: input.tool, details: { violations: checked.violations } },
      );
    }
  }

  const cost = computeCost(rule.cost, rule.costFromArg, plainArgs);
  const taint = collectTaint(deps, rule, input.args ?? {});

  assertRate(deps, resolved, input.tool, rule);
  assertBudget(deps, resolved, cost, input);

  let requiredApproval = rule.effect === 'approve';
  let reason = rule.effect === 'approve' ? 'policy.approve' : 'policy.allow';

  const taintAction = resolveTaintAction(rule, taint);
  if (taint.length > 0 && taintAction === 'deny') {
    throw new AgentGateError(
      ErrorCode.TAINT_DENIED,
      `Refusing to send untrusted content to ${rule.sinkClass ?? 'sensitive'} tool "${input.tool}"`,
      {
        agentId: input.agentId,
        tool: input.tool,
        details: { taintSources: taint.map((t) => t.source) },
      },
    );
  }
  if (taint.length > 0 && taintAction === 'approve') {
    requiredApproval = true;
    reason = 'taint.approve';
  }

  if (requiredApproval) {
    const approval = await requestApproval(
      deps.approvalHook,
      {
        agentId: input.agentId,
        role: resolved.role,
        tool: input.tool,
        args: plainArgs,
        reason,
        taint,
        cost,
      },
      deps.approvalTimeoutMs ?? DEFAULT_APPROVAL_TIMEOUT_MS,
    );
    if (!approval.approved) {
      throw new AgentGateError(
        ErrorCode.APPROVAL_DENIED,
        approval.reason ?? `Human approval was not granted for tool "${input.tool}"`,
        {
          agentId: input.agentId,
          tool: input.tool,
          ...(approval.approver !== undefined ? { details: { approver: approval.approver } } : {}),
        },
      );
    }
    reason = approval.reason ?? 'approval.granted';
    recordConsumption(deps, resolved, input.tool, rule, cost);
    return allowDecision(input, resolved, cost, reason, true, taint, approval.approver);
  }

  recordConsumption(deps, resolved, input.tool, rule, cost);
  return allowDecision(input, resolved, cost, reason, false, taint);
}

function collectTaint(deps: EngineDeps, rule: ToolRule, args: unknown): TaintTag[] {
  const direct = deps.taint.inspect(args);
  const sink = rule.sinkClass ?? 'none';
  if (sink === 'exfiltration' || sink === 'credential' || sink === 'network') {
    const concat = deps.taint.inspectConcatenated(args);
    return uniqueTags([...direct, ...concat]);
  }
  return uniqueTags(direct);
}

function uniqueTags(tags: TaintTag[]): TaintTag[] {
  const seen = new Set<string>();
  const out: TaintTag[] = [];
  for (const tag of tags) {
    const key = `${tag.source}@${tag.markedAt}@${tag.reason ?? ''}`;
    if (!seen.has(key)) {
      seen.add(key);
      out.push(tag);
    }
  }
  return out;
}

function resolveTaintAction(rule: ToolRule, taint: TaintTag[]): TaintAction | 'ignore' {
  if (taint.length === 0) return 'ignore';
  if (rule.taint?.onTainted) return rule.taint.onTainted;
  return defaultTaintAction(rule.sinkClass ?? 'none');
}

export function defaultTaintAction(sink: SinkClass): TaintAction {
  switch (sink) {
    case 'exfiltration':
    case 'credential':
    case 'code-exec':
      return 'deny';
    case 'network':
    case 'fs-write':
      return 'approve';
    case 'none':
      return 'allow';
  }
}

function assertRate(
  deps: EngineDeps,
  resolved: ResolvedAgent,
  tool: string,
  rule: ToolRule | undefined,
): void {
  if (
    resolved.limits.rate &&
    deps.rates.wouldExceed(agentRateKey(resolved.agentId), resolved.limits.rate)
  ) {
    throw new AgentGateError(
      ErrorCode.RATE_LIMIT,
      `Agent "${resolved.agentId}" exceeded its rate limit of ${resolved.limits.rate.maxCalls} calls per ${resolved.limits.rate.windowMs}ms`,
      { agentId: resolved.agentId, tool },
    );
  }
  if (rule?.rate && deps.rates.wouldExceed(toolRateKey(resolved.agentId, tool), rule.rate)) {
    throw new AgentGateError(
      ErrorCode.RATE_LIMIT,
      `Agent "${resolved.agentId}" exceeded the rate limit for tool "${tool}"`,
      { agentId: resolved.agentId, tool },
    );
  }
}

function assertBudget(
  deps: EngineDeps,
  resolved: ResolvedAgent,
  cost: number,
  input: AuthorizeInput,
): void {
  const budget = resolved.limits.budget;
  if (!budget || cost === 0) return;
  if (deps.budget.wouldExceed(resolved.agentId, budget.maxCost, cost)) {
    throw new AgentGateError(
      ErrorCode.BUDGET_EXCEEDED,
      `Agent "${resolved.agentId}" has insufficient remaining budget for a cost of ${cost} (max ${budget.maxCost})`,
      { agentId: input.agentId, tool: input.tool },
    );
  }
}

function recordConsumption(
  deps: EngineDeps,
  resolved: ResolvedAgent,
  tool: string,
  rule: ToolRule,
  cost: number,
): void {
  if (resolved.limits.rate) {
    deps.rates.record(agentRateKey(resolved.agentId), resolved.limits.rate.windowMs);
  }
  if (rule.rate) {
    deps.rates.record(toolRateKey(resolved.agentId, tool), rule.rate.windowMs);
  }
  if (cost > 0) {
    deps.budget.charge(resolved.agentId, cost);
  }
}

function allowDecision(
  input: AuthorizeInput,
  resolved: ResolvedAgent,
  cost: number,
  reason: string,
  requiredApproval: boolean,
  taint: TaintTag[],
  approver?: string,
): Decision {
  const decision: Decision = {
    effect: 'allow',
    reason,
    code: 'OK',
    agentId: input.agentId,
    role: resolved.role,
    tool: input.tool,
    cost,
    requiredApproval,
    taint,
    eventId: randomUUID(),
  };
  if (approver !== undefined) decision.approver = approver;
  return decision;
}

function isDecisionError(code: ErrorCode): boolean {
  return (
    code === ErrorCode.UNKNOWN_AGENT ||
    code === ErrorCode.UNKNOWN_TOOL ||
    code === ErrorCode.POLICY_DENIED ||
    code === ErrorCode.ARGUMENT_CONSTRAINT ||
    code === ErrorCode.RATE_LIMIT ||
    code === ErrorCode.BUDGET_EXCEEDED ||
    code === ErrorCode.TAINT_DENIED ||
    code === ErrorCode.APPROVAL_DENIED ||
    code === ErrorCode.APPROVAL_TIMEOUT
  );
}

function errorToDecision(err: AgentGateError, input: AuthorizeInput): Decision {
  return {
    effect: 'deny',
    reason: err.message,
    code: err.code,
    agentId: err.agentId ?? input.agentId,
    role: undefined,
    tool: err.tool ?? input.tool,
    cost: 0,
    requiredApproval: false,
    taint: [],
    eventId: randomUUID(),
  };
}

async function writeAudit(
  deps: EngineDeps,
  input: AuthorizeInput,
  decision: Decision,
  started: number,
): Promise<void> {
  const extraKeys = deps.policy.redaction?.additionalKeys ?? [];
  const redacted = redact(unwrapValue(input.args ?? {}), extraKeys);
  await deps.audit.append({
    id: decision.eventId,
    timestamp: deps.clock.nowIso(),
    agentId: decision.agentId,
    role: decision.role ?? null,
    tool: input.tool,
    arguments: redacted,
    decision: decision.effect,
    reason: decision.reason,
    code: decision.code,
    taintSources: decision.taint.map((t) => t.source),
    cost: decision.effect === 'allow' ? decision.cost : null,
    approver: decision.approver ?? null,
    latencyMs: Math.max(0, deps.clock.now() - started),
  });
}

export { isDecisionError };
