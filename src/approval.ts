import { AgentGateError, ErrorCode } from './errors.js';
import type { ApprovalDecision, ApprovalHook, ApprovalRequest } from './types.js';

export const DEFAULT_APPROVAL_TIMEOUT_MS = 30_000;

export async function requestApproval(
  hook: ApprovalHook | undefined,
  request: ApprovalRequest,
  timeoutMs: number,
): Promise<ApprovalDecision> {
  if (!hook) {
    throw new AgentGateError(
      ErrorCode.APPROVAL_DENIED,
      `Tool "${request.tool}" requires approval but no approval hook is configured`,
      { agentId: request.agentId, tool: request.tool },
    );
  }

  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const result = await Promise.race([
      Promise.resolve()
        .then(() => hook(request))
        .catch((cause: unknown) => {
          throw new AgentGateError(
            ErrorCode.APPROVAL_DENIED,
            'Approval hook failed; denying the call',
            { agentId: request.agentId, tool: request.tool, cause },
          );
        }),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          reject(
            new AgentGateError(
              ErrorCode.APPROVAL_TIMEOUT,
              `Approval hook timed out after ${timeoutMs}ms`,
              { agentId: request.agentId, tool: request.tool },
            ),
          );
        }, timeoutMs);
      }),
    ]);
    if (typeof result.approved !== 'boolean') {
      throw new AgentGateError(
        ErrorCode.APPROVAL_DENIED,
        'Approval hook returned an invalid decision; denying the call',
        { agentId: request.agentId, tool: request.tool },
      );
    }
    return result;
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}
