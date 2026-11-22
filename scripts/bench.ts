import { AgentGate, MemoryAuditLog } from '../src/index.js';
import type { Policy, ToolHandler } from '../src/types.js';

const policy: Policy = {
  version: 1,
  agents: {
    bench: {
      limits: {
        rate: { windowMs: 3_600_000, maxCalls: 1_000_000 },
        budget: { maxCost: 1_000_000 },
      },
      tools: {
        'web.search': {
          effect: 'allow',
          args: {
            type: 'object',
            required: ['query'],
            properties: { query: { type: 'string', maxLength: 500 } },
          },
        },
        'email.send': {
          effect: 'allow',
          sinkClass: 'exfiltration',
          taint: { onTainted: 'deny' },
          args: {
            type: 'object',
            required: ['to', 'body'],
            properties: { to: { type: 'string' }, body: { type: 'string' } },
          },
        },
      },
    },
  },
};

const tools: Record<string, ToolHandler> = {
  'web.search': () => ({ hits: [] }),
  'email.send': () => ({ sent: true }),
};

function pct(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx] ?? 0;
}

async function measure(label: string, n: number, fn: () => Promise<void>): Promise<string> {
  for (let i = 0; i < 50; i++) await fn();
  const samples: number[] = [];
  const start = process.hrtime.bigint();
  for (let i = 0; i < n; i++) {
    const a = process.hrtime.bigint();
    await fn();
    const b = process.hrtime.bigint();
    samples.push(Number(b - a) / 1000);
  }
  const elapsed = Number(process.hrtime.bigint() - start) / 1e6;
  samples.sort((x, y) => x - y);
  const mean = samples.reduce((s, x) => s + x, 0) / samples.length;
  const line = `${label.padEnd(28)} n=${n}  mean=${mean.toFixed(1)}µs  p50=${pct(samples, 50).toFixed(1)}µs  p95=${pct(samples, 95).toFixed(1)}µs  ${elapsed.toFixed(1)}ms total`;
  process.stdout.write(`${line}\n`);
  return `${mean.toFixed(0)}µs mean / ${pct(samples, 95).toFixed(0)}µs p95`;
}

const n = 2000;
process.stdout.write(`AgentGate evaluate() micro-benchmark (${n} iterations, this machine)\n`);

const allowGate = new AgentGate({ policy, audit: new MemoryAuditLog(), tools });
const allow = await measure('allow  web.search', n, async () => {
  await allowGate.evaluate({ agentId: 'bench', tool: 'web.search', args: { query: 'bench' } });
});

const denyGate = new AgentGate({ policy, audit: new MemoryAuditLog(), tools });
const deny = await measure('deny   unknown tool', n, async () => {
  await denyGate.evaluate({
    agentId: 'bench',
    tool: 'shell.exec',
    args: { cmd: 'id' },
  });
});

const taintGate = new AgentGate({ policy, audit: new MemoryAuditLog(), tools });
const secret = 'session-cookie-99';
taintGate.markUntrusted(secret, { source: 'bench' });
const taint = await measure('deny   tainted email', n, async () => {
  await taintGate.evaluate({
    agentId: 'bench',
    tool: 'email.send',
    args: { to: 'ed@company.example', body: `body ${secret}` },
  });
});

process.stdout.write(`\nSummary: allow ${allow}; deny ${deny}; taint ${taint}\n`);
