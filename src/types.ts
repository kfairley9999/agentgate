import type { ErrorCode } from './errors.js';

export type DecisionCode = ErrorCode | 'OK';

export type Effect = 'allow' | 'deny' | 'approve';

export type SinkClass =
  'none' | 'network' | 'exfiltration' | 'credential' | 'code-exec' | 'fs-write';

export type SourceClass = 'trusted' | 'untrusted';

export type TaintAction = 'deny' | 'approve' | 'allow';

export type ArgSchema =
  StringArgSchema | NumberArgSchema | BooleanArgSchema | ArrayArgSchema | ObjectArgSchema;

export interface StringArgSchema {
  type: 'string';
  minLength?: number;
  maxLength?: number;
  pattern?: string;
  denyPattern?: string;
  enum?: string[];
}

export interface NumberArgSchema {
  type: 'number' | 'integer';
  min?: number;
  max?: number;
}

export interface BooleanArgSchema {
  type: 'boolean';
}

export interface ArrayArgSchema {
  type: 'array';
  items?: ArgSchema;
  minItems?: number;
  maxItems?: number;
}

export interface ObjectArgSchema {
  type: 'object';
  properties?: Record<string, ArgSchema>;
  required?: string[];
  additionalProperties?: boolean;
}

export interface RateLimitConfig {
  windowMs: number;
  maxCalls: number;
}

export interface BudgetConfig {
  maxCost: number;
  currency?: string;
}

export interface Limits {
  rate?: RateLimitConfig;
  budget?: BudgetConfig;
}

export interface TaintRule {
  /** What to do when a tainted value reaches this tool. */
  onTainted?: TaintAction;
}

export interface CostFromArg {
  /** Dot path into the arguments object, e.g. "maxTokens". */
  path: string;
  multiplier: number;
}

export interface ToolRule {
  effect: Effect;
  args?: ObjectArgSchema;
  /** Fixed cost charged on an allowed (or approved) invocation. */
  cost?: number;
  costFromArg?: CostFromArg;
  sinkClass?: SinkClass;
  sourceClass?: SourceClass;
  taint?: TaintRule;
  rate?: RateLimitConfig;
}

export interface RolePolicy {
  tools: Record<string, ToolRule>;
  limits?: Limits;
}

export interface AgentPolicy {
  role?: string;
  tools?: Record<string, ToolRule>;
  limits?: Limits;
}

export interface RedactionConfig {
  additionalKeys?: string[];
}

export interface Policy {
  version: 1;
  /**
   * Applied when an agent is known but the tool is not listed.
   * Defaults to "deny". "allow" is supported for break-glass policies and
   * is a footgun; unknown agents are always denied regardless of this value.
   */
  defaultEffect?: 'deny' | 'allow';
  roles?: Record<string, RolePolicy>;
  agents: Record<string, AgentPolicy>;
  redaction?: RedactionConfig;
}

export interface ResolvedAgent {
  agentId: string;
  role: string | undefined;
  tools: Record<string, ToolRule>;
  limits: Limits;
  defaultEffect: 'deny' | 'allow';
}

export interface TaintTag {
  source: string;
  markedAt: string;
  /** Optional operator-supplied context (never include secrets here). */
  reason?: string;
}

export type DecisionEffect = 'allow' | 'deny';

export interface Decision {
  effect: DecisionEffect;
  reason: string;
  code: DecisionCode;
  agentId: string;
  role: string | undefined;
  tool: string;
  cost: number;
  requiredApproval: boolean;
  taint: TaintTag[];
  eventId: string;
  approver?: string;
}

export interface InvokeRequest {
  agentId: string;
  tool: string;
  args?: unknown;
}

export interface InvokeResult<T = unknown> {
  value: T;
  decision: Decision;
}

export interface ApprovalRequest {
  agentId: string;
  role: string | undefined;
  tool: string;
  args: unknown;
  reason: string;
  taint: TaintTag[];
  cost: number;
}

export interface ApprovalDecision {
  approved: boolean;
  reason?: string;
  approver?: string;
}

export type ApprovalHook = (request: ApprovalRequest) => Promise<ApprovalDecision>;

export type ToolHandler = (args: Record<string, unknown>) => unknown;

export interface Clock {
  now(): number;
  nowIso(): string;
}

export interface AuditRecord {
  id: string;
  seq: number;
  timestamp: string;
  prevHash: string;
  hash: string;
  agentId: string;
  role: string | null;
  tool: string;
  arguments: unknown;
  decision: 'allow' | 'deny' | 'error';
  reason: string;
  code: DecisionCode;
  taintSources: string[];
  cost: number | null;
  approver: string | null;
  latencyMs: number | null;
}

export interface AuditVerifyReport {
  ok: boolean;
  checked: number;
  failure?: { seq: number; id: string; reason: string };
}

export interface AuditLog {
  append(record: Omit<AuditRecord, 'seq' | 'prevHash' | 'hash'>): Promise<AuditRecord>;
  list(): Promise<readonly AuditRecord[]>;
  verify(): Promise<AuditVerifyReport>;
}

export interface DownstreamTools {
  list(): Promise<DownstreamToolInfo[]>;
  call(name: string, args: Record<string, unknown>): Promise<unknown>;
}

export interface DownstreamToolInfo {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
}
