import type { Clock, RateLimitConfig } from './types.js';

export class RateLimiter {
  private readonly hits = new Map<string, number[]>();

  constructor(private readonly clock: Clock) {}

  /**
   * Returns the number of calls already in the window (before recording this one).
   * If the call is allowed, the caller should then `record`.
   */
  count(key: string, windowMs: number): number {
    const now = this.clock.now();
    const cutoff = now - windowMs;
    const existing = this.hits.get(key) ?? [];
    const pruned = existing.filter((t) => t > cutoff);
    if (pruned.length === 0) this.hits.delete(key);
    else this.hits.set(key, pruned);
    return pruned.length;
  }

  wouldExceed(key: string, config: RateLimitConfig): boolean {
    return this.count(key, config.windowMs) >= config.maxCalls;
  }

  record(key: string, windowMs: number): void {
    const now = this.clock.now();
    const cutoff = now - windowMs;
    const existing = this.hits.get(key) ?? [];
    const pruned = existing.filter((t) => t > cutoff);
    pruned.push(now);
    this.hits.set(key, pruned);
  }

  reset(): void {
    this.hits.clear();
  }
}

export function agentRateKey(agentId: string): string {
  return `agent:${agentId}`;
}

export function toolRateKey(agentId: string, tool: string): string {
  return `tool:${agentId}:${tool}`;
}
