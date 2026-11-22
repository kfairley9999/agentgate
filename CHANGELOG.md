# Changelog

All notable changes to this project are documented in this file.

## 0.1.0 — 2026-11-21

First public release.

- Declarative least-privilege policies per agent and role, with allow / deny / approve effects
- Argument constraints (types, ranges, enums, required/deny regexes)
- Rate limits and spend budgets, applied only to allowed calls
- Explicit taint tracking of untrusted content, with substring, base64, and URL-encoding checks
- Human approval hooks with fail-closed timeouts
- Tamper-evident, hash-chained append-only audit log (in-memory or JSONL)
- Library API (`AgentGate`, `bind`) and an MCP JSON-RPC proxy
- Red-team tests for injected tool choice, exfiltration fixtures, identity isolation, and audit tampering
