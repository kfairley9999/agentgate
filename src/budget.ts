export class BudgetLedger {
  private readonly spent = new Map<string, number>();

  remaining(agentId: string, maxCost: number): number {
    return maxCost - (this.spent.get(agentId) ?? 0);
  }

  wouldExceed(agentId: string, maxCost: number, cost: number): boolean {
    return this.remaining(agentId, maxCost) < cost;
  }

  charge(agentId: string, cost: number): number {
    const next = (this.spent.get(agentId) ?? 0) + cost;
    this.spent.set(agentId, next);
    return next;
  }

  spentBy(agentId: string): number {
    return this.spent.get(agentId) ?? 0;
  }

  reset(): void {
    this.spent.clear();
  }
}

export function computeCost(
  fixed: number | undefined,
  costFromArg: { path: string; multiplier: number } | undefined,
  args: Record<string, unknown>,
): number {
  let cost = fixed ?? 0;
  if (costFromArg) {
    const raw = getPath(args, costFromArg.path);
    const n = typeof raw === 'number' && Number.isFinite(raw) ? raw : 0;
    cost += n * costFromArg.multiplier;
  }
  if (!Number.isFinite(cost) || cost < 0) return 0;
  return cost;
}

function getPath(obj: Record<string, unknown>, path: string): unknown {
  const parts = path.split('.').filter((p) => p.length > 0);
  let cur: unknown = obj;
  for (const part of parts) {
    if (cur === null || typeof cur !== 'object' || Array.isArray(cur)) return undefined;
    cur = (cur as Record<string, unknown>)[part];
  }
  return cur;
}
