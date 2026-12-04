# AgentGate

[![CI](https://github.com/kfairley9999/agentgate/actions/workflows/ci.yml/badge.svg)](https://github.com/kfairley9999/agentgate/actions/workflows/ci.yml)

A policy-enforcement layer between AI agents and their tools.

Agents are useful because they _call tools_. They are dangerous for the same reason: a retrieved page, a pasted email, or a confused deputy can talk a model into calling the wrong tool with the wrong arguments. Prompts are not a control plane. AgentGate is.

AgentGate is a small TypeScript library, plus an MCP proxy, that enforces **least-privilege policies** on every tool call: allow, deny, or ask a human; check arguments against a schema; track untrusted content into sensitive sinks; cap rate and spend; and write a **hash-chained audit log**.

It is built by [Kevin Fairley](https://kfairley9999.github.io) (Provefirst, Los Angeles) as part of a line of work on autonomous multi-agent orchestration. It is a v0.1 control plane, not a complete security product — read [Limitations](#limitations) and [THREAT_MODEL.md](./THREAT_MODEL.md) before you rely on it.

## What it is for

- A multi-agent crew that shares a process (researcher, writer, publisher) and must not share permissions.
- An MCP server you would rather not expose raw to a model. AgentGate can sit in front and only list or invoke what the calling agent is allowed to use.
- Anyone who wants a decision record they can verify later, not just a log file they have to trust.

## What it is not

- A sandbox for the tools themselves. Once a call is allowed, the tool runs as whatever you registered.
- A prompt-injection _classifier_. AgentGate does not try to guess the model's intent from prose. It enforces the policy on the tool call that follows, and it can refuse to send marked untrusted content to an exfil sink.
- An identity provider. The host is responsible for the `agentId` it passes in. `gate.bind(id)` only prevents accidental mix-ups.

## Architecture

```mermaid
flowchart LR
  subgraph Untrusted
    A[Agent / orchestrator]
    M[Model output]
    W[Retrieved web, email, user text]
  end
  subgraph AgentGate
    P[Policy engine]
    T[Taint tracker]
    R[Rate and budget]
    H[Approval hook]
    L[Hash-chained audit log]
  end
  S[Registered tools / MCP servers]
  M --> A
  W -->|markUntrusted| T
  A -->|tool call| P
  P --> T --> R --> H
  H -->|allow| S
  P --> L
```

Every `evaluate`, `authorize`, or `invoke` walks the same path, fails closed, and appends an audit record — including denials.

## Quickstart

Requires Node.js 22.13+. This repository is not published to npm; clone it and install from source.

```bash
git clone https://github.com/kfairley9999/agentgate.git
cd agentgate
npm ci
npm test
npm run demo
```

### Library

```ts
import { AgentGate, MemoryAuditLog } from './src/index.js';
import { loadPolicyFile } from './src/index.js';

const gate = new AgentGate({
  policy: await loadPolicyFile('examples/research-crew.policy.json'),
  audit: new MemoryAuditLog(),
  tools: {
    'web.search': async (args) => search(args),
    'email.send': async (args) => send(args),
  },
  approvalHook: async (req) => ({
    approved: false,
    reason: 'no human is on call',
  }),
});

const researcher = gate.bind('researcher-1');

// Mark anything you did not produce yourself.
const page = gate.markUntrusted(await fetchPage(url), { source: 'web.fetch' });

await researcher.invoke('notes.write', { path: 'notes/brief.md', body: page });

// This is denied: email.send is not in the researcher's policy,
// and the body is tainted even for a publisher.
const decision = await researcher.evaluate('email.send', {
  to: 'ed@company.example',
  subject: 'brief',
  body: page,
});
```

`evaluate` returns a decision and never throws on a policy denial (it still writes the audit log). `authorize` and `invoke` throw `AgentGateError` when the decision is `deny`.

### MCP proxy

`agentgate-proxy` speaks JSON-RPC over stdio (Content-Length framing, or one JSON object per line for local testing). It lists and calls only the tools the given agent may use.

```bash
npx tsx src/bin/proxy.ts \
  --policy examples/research-crew.policy.json \
  --agent-id researcher-1 \
  --tools ./examples/tools.js \
  --audit ./data/audit.jsonl
```

You can also construct the handler in process with `createMcpHandler` and an `InProcessDownstream`.

## Policy

Policies are JSON documents, validated and frozen at load time. Unknown agents are always denied. Unknown tools inherit `defaultEffect`, which defaults to `deny`.

```json
{
  "version": 1,
  "defaultEffect": "deny",
  "roles": {
    "researcher": {
      "limits": {
        "rate": { "windowMs": 60000, "maxCalls": 20 },
        "budget": { "maxCost": 5, "currency": "usd" }
      },
      "tools": {
        "web.fetch": {
          "effect": "allow",
          "sourceClass": "untrusted",
          "sinkClass": "network",
          "taint": { "onTainted": "deny" },
          "cost": 0.02,
          "args": {
            "type": "object",
            "required": ["url"],
            "properties": {
              "url": {
                "type": "string",
                "pattern": "^https://",
                "denyPattern": "localhost|127\\.0\\.0\\.1|169\\.254\\.|file:",
                "maxLength": 2000
              }
            }
          }
        }
      }
    },
    "publisher": {
      "tools": {
        "email.send": {
          "effect": "approve",
          "sinkClass": "exfiltration",
          "taint": { "onTainted": "deny" },
          "args": {
            "type": "object",
            "required": ["to", "subject", "body"],
            "properties": {
              "to": { "type": "string", "pattern": "@company\\.example$" },
              "subject": { "type": "string", "maxLength": 200 },
              "body": { "type": "string", "maxLength": 8000 }
            }
          }
        }
      }
    }
  },
  "agents": {
    "researcher-1": { "role": "researcher" },
    "publisher-1": { "role": "publisher" }
  }
}
```

Agent-level tool rules replace role rules of the same name, so a writer can inherit `researcher` and then deny `web.fetch`. When both role and agent set limits, AgentGate keeps the tighter of the two.

### Effects and taint

| Tool `effect` | Meaning                                                                   |
| ------------- | ------------------------------------------------------------------------- |
| `allow`       | Run if arguments, taint, rate, and budget checks pass.                    |
| `deny`        | Always refuse.                                                            |
| `approve`     | Call the approval hook; fail closed on timeout, throw, or a missing hook. |

If a tainted value reaches a tool, `taint.onTainted` decides the outcome. When it is omitted, the default depends on `sinkClass`:

| `sinkClass`                               | Default `onTainted` |
| ----------------------------------------- | ------------------- |
| `exfiltration`, `credential`, `code-exec` | `deny`              |
| `network`, `fs-write`                     | `approve`           |
| `none` (or omitted)                       | `allow`             |

`sourceClass: "untrusted"` means `invoke()` will mark the tool's return value so later calls can see it.

### Argument constraints

A small JSON-Schema-like language: `string`, `number`, `integer`, `boolean`, `array`, `object`, with `pattern`, `denyPattern`, `enum`, ranges, and `required`. Object schemas default to `additionalProperties: false`. Patterns that look like nested-quantifier ReDoS are rejected when the policy is loaded.

## Audit log

Each event is a JSON object with a SHA-256 over a canonical (sorted-key) payload that includes the previous hash. The first record uses a genesis `prevHash` of 64 zeros. `audit.verify()` walks the chain and reports the first break.

`MemoryAuditLog` is for tests and short runs. `FileAuditLog` appends JSONL (file mode `0600` on create) and reloads the chain on the next process. The hash chain is the integrity mechanism; the filesystem is not itself immutable. See [THREAT_MODEL.md](./THREAT_MODEL.md).

Sensitive argument keys (`password`, `token`, `api_key`, and similar, plus `redaction.additionalKeys` in the policy) are stored as `[redacted]`.

## Overhead

Measured with `npm run bench` (2,000 iterations of `evaluate()`, including the in-memory audit append). These are not a promise of production latency.

<!-- BENCH:START -->

```
allow  web.search          n=2000  mean=44µs   p50=34µs   p95=57µs
deny   unknown tool        n=2000  mean=18µs   p50=13µs   p95=19µs
deny   tainted email       n=2000  mean=34µs   p50=20µs   p95=54µs
```

<!-- BENCH:END -->

Re-run `npm run bench` on your machine. These figures were measured on the development box used for the v0.1.0 release (Node 24, Linux x64).

## Limitations

Read [THREAT_MODEL.md](./THREAT_MODEL.md) for the full STRIDE analysis. The short version:

- The host must pass the correct `agentId` and must mark untrusted inputs (or run them through `invoke()` on a `sourceClass: "untrusted"` tool).
- Taint tracking looks for exact values, substrings of length ≥ 8, URL-encoding, and Base64. It does not catch homoglyphs, hashing, paraphrase, or secrets split across separate calls.
- Rate limits and budgets are in-memory, per process.
- Argument `denyPattern`s on URLs are string checks, not a DNS-resolving SSRF guard.
- This package is not published to npm. There is no hosted service.

## Tests and CI

```bash
npm test              # unit, integration, and red-team suites
npm run test:coverage
npm run typecheck
npm run lint
npm run demo
```

The suite is 63 tests. The red-team files (`test/redteam/`) assert that AgentGate _blocks_ representative fixtures: injected tool choice, exfiltration of marked content (including Base64, query strings, and split fields), SSRF-shaped URLs, path traversal, identity smuggling in arguments, and audit-log tampering. Those files are not stand-alone attack scripts.

CI (GitHub Actions) runs lint, format, typecheck, tests, coverage thresholds, a production build, and the demo on Node 22.

## Tech stack

TypeScript on Node.js 22+, Zod. Tests: Vitest with coverage; ESLint.

## License

MIT © 2026 Kevin Fairley
