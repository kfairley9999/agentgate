export const ErrorCode = {
  POLICY_INVALID: 'POLICY_INVALID',
  UNKNOWN_AGENT: 'UNKNOWN_AGENT',
  UNKNOWN_TOOL: 'UNKNOWN_TOOL',
  POLICY_DENIED: 'POLICY_DENIED',
  ARGUMENT_CONSTRAINT: 'ARGUMENT_CONSTRAINT',
  RATE_LIMIT: 'RATE_LIMIT',
  BUDGET_EXCEEDED: 'BUDGET_EXCEEDED',
  TAINT_DENIED: 'TAINT_DENIED',
  APPROVAL_DENIED: 'APPROVAL_DENIED',
  APPROVAL_TIMEOUT: 'APPROVAL_TIMEOUT',
  AUDIT_INTEGRITY: 'AUDIT_INTEGRITY',
  TOOL_ERROR: 'TOOL_ERROR',
  INTERNAL: 'INTERNAL',
} as const;

export type ErrorCode = (typeof ErrorCode)[keyof typeof ErrorCode];

export class AgentGateError extends Error {
  readonly code: ErrorCode;
  readonly agentId?: string;
  readonly tool?: string;
  readonly details?: Record<string, unknown>;

  constructor(
    code: ErrorCode,
    message: string,
    options?: {
      agentId?: string;
      tool?: string;
      details?: Record<string, unknown>;
      cause?: unknown;
    },
  ) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = 'AgentGateError';
    this.code = code;
    if (options?.agentId !== undefined) this.agentId = options.agentId;
    if (options?.tool !== undefined) this.tool = options.tool;
    if (options?.details !== undefined) this.details = options.details;
  }
}
