export { AgentGate, BoundAgent } from './gate.js';
export type { AgentGateOptions } from './gate.js';
export { AgentGateError, ErrorCode } from './errors.js';
export { parsePolicy, loadPolicyFile, resolveAgent, resolveToolRule } from './policy.js';
export { MemoryAuditLog, FileAuditLog, GENESIS_HASH, hashRecord, verifyRecords } from './audit.js';
export { TaintTracker, isTainted, unwrapValue, TAINT, SUBSTRING_MIN_LENGTH } from './taint.js';
export type { Tainted } from './taint.js';
export { SystemClock, FrozenClock } from './clock.js';
export { defaultTaintAction } from './engine.js';
export { createMcpHandler, InProcessDownstream } from './mcp/handler.js';
export type { JsonRpcRequest, JsonRpcResponse, McpHandlerOptions } from './mcp/handler.js';
export { runStdioLoop } from './mcp/stdio.js';
export { redact } from './redaction.js';
export { canonicalJson } from './canonical.js';

export type {
  Policy,
  AgentPolicy,
  RolePolicy,
  ToolRule,
  ArgSchema,
  ObjectArgSchema,
  Decision,
  DecisionCode,
  InvokeRequest,
  InvokeResult,
  ApprovalHook,
  ApprovalRequest,
  ApprovalDecision,
  AuditLog,
  AuditRecord,
  AuditVerifyReport,
  TaintTag,
  SinkClass,
  SourceClass,
  Effect,
  Limits,
  Clock,
  ToolHandler,
  DownstreamTools,
  DownstreamToolInfo,
} from './types.js';
