import { requestApproval } from './approval.js';
import { FileAuditLog, MemoryAuditLog } from './audit.js';
import { BudgetLedger } from './budget.js';
import { SystemClock } from './clock.js';
import { evaluate, authorize, defaultTaintAction } from './engine.js';
import { AgentGateError, ErrorCode } from './errors.js';
import { Mutex } from './mutex.js';
import { parsePolicy, resolveAgent, resolveToolRule } from './policy.js';
import { RateLimiter } from './rate-limit.js';
import { TaintTracker, isTainted, unwrapValue, type Tainted } from './taint.js';
import type {
  ApprovalHook,
  AuditLog,
  Clock,
  Decision,
  InvokeRequest,
  InvokeResult,
  Policy,
  TaintTag,
  ToolHandler,
} from './types.js';

export interface AgentGateOptions {
  policy: Policy;
  audit?: AuditLog;
  approvalHook?: ApprovalHook;
  approvalTimeoutMs?: number;
  tools?: Record<string, ToolHandler>;
  clock?: Clock;
}

export class AgentGate {
  readonly policy: Policy;
  readonly audit: AuditLog;
  readonly clock: Clock;
  private readonly taint = new TaintTracker();
  private readonly rates: RateLimiter;
  private readonly budget = new BudgetLedger();
  private readonly mutex = new Mutex();
  private readonly tools: Record<string, ToolHandler>;
  private readonly approvalHook?: ApprovalHook;
  private readonly approvalTimeoutMs?: number;

  constructor(options: AgentGateOptions) {
    this.policy = parsePolicy(options.policy);
    this.audit = options.audit ?? new MemoryAuditLog();
    this.clock = options.clock ?? new SystemClock();
    this.rates = new RateLimiter(this.clock);
    this.tools = { ...(options.tools ?? {}) };
    if (options.approvalHook !== undefined) this.approvalHook = options.approvalHook;
    if (options.approvalTimeoutMs !== undefined) {
      this.approvalTimeoutMs = options.approvalTimeoutMs;
    }
  }

  /**
   * Mark a value as untrusted. Subsequent tool calls that carry this value
   * (or a substring / common encoding of it) into a sensitive sink are
   * denied or sent for approval, according to the tool's taint rule.
   */
  markUntrusted<T>(value: T, tag: { source: string; reason?: string }): Tainted<T> {
    const full: TaintTag = {
      source: tag.source,
      markedAt: this.clock.nowIso(),
      ...(tag.reason !== undefined ? { reason: tag.reason } : {}),
    };
    return this.taint.mark(value, full);
  }

  /** Returns a decision without throwing on policy denials. Still writes the audit log. */
  evaluate(request: InvokeRequest): Promise<Decision> {
    return this.mutex.run(() => evaluate(this.deps(), request));
  }

  /** Like evaluate, but throws AgentGateError when the decision is deny. */
  authorize(request: InvokeRequest): Promise<Decision> {
    return this.mutex.run(() => authorize(this.deps(), request));
  }

  /**
   * Authorize, then run a registered tool handler. If the tool is declared
   * `sourceClass: "untrusted"`, the return value is marked tainted.
   */
  async invoke<T = unknown>(request: InvokeRequest): Promise<InvokeResult<T>> {
    return this.mutex.run(async () => {
      const decision = await authorize(this.deps(), request);
      const handler = this.tools[request.tool];
      if (!handler) {
        throw new AgentGateError(
          ErrorCode.TOOL_ERROR,
          `Tool "${request.tool}" is not registered with this AgentGate instance`,
          { agentId: request.agentId, tool: request.tool },
        );
      }
      const args = unwrapValue(request.args ?? {}) as Record<string, unknown>;
      let raw: unknown;
      try {
        raw = await handler(args);
      } catch (cause) {
        throw new AgentGateError(
          ErrorCode.TOOL_ERROR,
          `Tool "${request.tool}" threw during execution`,
          { agentId: request.agentId, tool: request.tool, cause },
        );
      }
      const resolved = resolveAgent(this.policy, request.agentId);
      const rule = resolveToolRule(resolved, request.tool);
      const unwrapped = unwrapValue(raw);
      if (rule?.sourceClass === 'untrusted') {
        const marked = this.markUntrusted(unwrapped, { source: request.tool });
        return { value: marked as T, decision };
      }
      return { value: unwrapped as T, decision };
    });
  }

  /** Bind calls to a single agent id so an orchestrator cannot mix identities by accident. */
  bind(agentId: string): BoundAgent {
    if (!this.policy.agents[agentId]) {
      throw new AgentGateError(ErrorCode.UNKNOWN_AGENT, `Unknown agent "${agentId}"`, { agentId });
    }
    return new BoundAgent(this, agentId);
  }

  /**
   * Policy-only visibility check. Does not consume rate limits or write audit
   * records — use this for tools/list filtering.
   */
  toolAccess(agentId: string, tool: string): 'allow' | 'approve' | 'deny' {
    const resolved = resolveAgent(this.policy, agentId);
    const rule = resolveToolRule(resolved, tool);
    if (!rule) return resolved.defaultEffect === 'allow' ? 'allow' : 'deny';
    return rule.effect;
  }

  spent(agentId: string): number {
    return this.budget.spentBy(agentId);
  }

  registerTool(name: string, handler: ToolHandler): void {
    this.tools[name] = handler;
  }

  defaultTaintAction = defaultTaintAction;

  private deps() {
    const deps = {
      policy: this.policy,
      audit: this.audit,
      taint: this.taint,
      rates: this.rates,
      budget: this.budget,
      clock: this.clock,
      ...(this.approvalHook !== undefined ? { approvalHook: this.approvalHook } : {}),
      ...(this.approvalTimeoutMs !== undefined
        ? { approvalTimeoutMs: this.approvalTimeoutMs }
        : {}),
    };
    return deps;
  }
}

export class BoundAgent {
  constructor(
    private readonly gate: AgentGate,
    readonly agentId: string,
  ) {}

  markUntrusted<T>(value: T, tag: { source: string; reason?: string }): Tainted<T> {
    return this.gate.markUntrusted(value, tag);
  }

  evaluate(tool: string, args?: unknown): Promise<Decision> {
    return this.gate.evaluate({ agentId: this.agentId, tool, args });
  }

  authorize(tool: string, args?: unknown): Promise<Decision> {
    return this.gate.authorize({ agentId: this.agentId, tool, args });
  }

  invoke<T = unknown>(tool: string, args?: unknown): Promise<InvokeResult<T>> {
    return this.gate.invoke<T>({ agentId: this.agentId, tool, args });
  }
}

export { isTainted, unwrapValue, requestApproval, FileAuditLog, MemoryAuditLog };
