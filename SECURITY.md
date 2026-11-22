# Security policy

## Reporting a vulnerability

Email [kfairley9999@gmail.com](mailto:kfairley9999@gmail.com) with a description, steps to reproduce, and the affected version or commit. Please do not open a public GitHub issue for an unfixed vulnerability.

I will acknowledge a valid report as soon as I can and will tell you when a fix is published.

## Supported versions

The `main` branch and the latest GitHub release are supported.

## Scope

AgentGate is a library and a local MCP proxy. In scope: policy bypasses, taint-tracking bypasses that the documentation claims to catch, audit hash-chain breaks, and secret leakage through the audit log.

Out of scope: prompt-injection attacks against a model that never pass through AgentGate, vulnerabilities in tools you register behind the gate, and host processes that lie about `agentId`.

There is no bug bounty.
