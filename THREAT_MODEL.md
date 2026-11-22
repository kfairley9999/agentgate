# Threat model

AgentGate is a policy-enforcement layer that sits between an orchestrator (or MCP client) and the tools those agents may call. It is not a sandbox for tool implementations, and it is not a prompt-injection detector for model output in general.

This document describes what v0.1.0 tries to prevent, what it assumes, and what it does not claim.

## Assets

| Asset                                                | Why it matters                                                                                         |
| ---------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| Tool capabilities                                    | Email, filesystem writes, outbound HTTP, and similar actions can move or destroy data, or spend money. |
| Secrets and retrieved content in the agent's context | Model context often holds API keys, customer data, or untrusted web text.                              |
| Policy documents                                     | A loosened policy is a permanent privilege change.                                                     |
| Audit log integrity                                  | Operators need a reliable record of what was allowed or denied.                                        |
| Spend / quota                                        | Per-call costs and rate limits are the only budget control in many agent stacks.                       |
| Agent identity                                       | Permissions are keyed by `agentId`. A swapped identity is a privilege change.                          |

## Trust boundaries

```
  untrusted                         AgentGate                         more trusted
  ---------                         ---------                         ------------
  model output                      policy engine                     operator-supplied policy
  retrieved web / email             taint tracker                     AgentGate code
  user-pasted text                  rate / budget                     registered tool *interfaces*
  tool *outputs* marked untrusted   approval hook                     (the tool body is *not* sandboxed)
  MCP clients                       hash-chained audit log
```

- **Untrusted:** anything a model produced, anything fetched from the network, anything a user pasted, and any tool result marked `sourceClass: "untrusted"`.
- **Trusted (operator):** the policy file, the approval hook implementation, and the host's choice of `agentId`.
- **Semi-trusted (host):** the process that constructs `InvokeRequest`. AgentGate believes the `agentId` the host passes. It does not authenticate agents on its own.
- **Outside the boundary:** the operating system, the model provider, and the bodies of tools you register. If an allowed tool is itself vulnerable, AgentGate will not save you.

## Assumptions

1. The host authenticates or assigns `agentId` itself. A bound handle (`gate.bind(id)`) only prevents accidental mix-ups, not a hostile host.
2. Untrusted content is marked, either by you (`markUntrusted`) or automatically when a tool with `sourceClass: "untrusted"` returns through `invoke()`. Plain strings that were never marked are not tainted.
3. Policy files are supplied by an operator, not by a model.
4. A single AgentGate instance is the policy decision point for that process. Two gates with different policies are two decision points.
5. The audit log's integrity is the hash chain. A FileAuditLog is append-only at the API level; the filesystem itself is not immutable unless you put the file on WORM storage or equivalent.

## STRIDE

### Spoofing

| Threat                                                                                   | Mitigation                                                                                                                                                           | Residual risk                                                       |
| ---------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------- |
| A tool argument contains `agentId`, `run_as`, or `role` in an attempt to change identity | Identity is taken only from the request the host makes, never from tool arguments. Extra properties are rejected when `additionalProperties` is false (the default). | A compromised host can call `authorize` as any agent it knows.      |
| Tool name confusion (`email.send `, `Email.Send`, path-like names)                       | Tool names are exact, case-sensitive matches against the policy. Invalid names are rejected at policy load.                                                          | Operators must spell tool names the same way the orchestrator does. |

### Tampering

| Threat                                    | Mitigation                                                                                                       | Residual risk                                                                                                                                                               |
| ----------------------------------------- | ---------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Rewrite, delete, or insert an audit event | Each record hashes a canonical payload that includes `prevHash`. `verify()` walks the chain from a genesis hash. | An attacker who can rewrite the file _and_ recompute the entire chain produces a new, internally consistent log. Detecting that needs an external checkpoint (not in v0.1). |
| Mutate a loaded policy at runtime         | `parsePolicy` deep-freezes the object.                                                                           | The host can construct a new `AgentGate` with a looser policy.                                                                                                              |

### Repudiation

| Threat                                    | Mitigation                                                                                                       | Residual risk                                                                                                                                     |
| ----------------------------------------- | ---------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| A denied or allowed call leaves no record | `evaluate` / `authorize` / `invoke` write an audit record for both allow and deny, including argument redaction. | A crash after the tool runs but before a second "execution" event is not modeled; v0.1 logs the _decision_, not a two-phase commit with the tool. |

### Information disclosure

| Threat                                            | Mitigation                                                                                                                                                                                                                                                  | Residual risk                                                                                                                           |
| ------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------- |
| Secrets in arguments are written to the audit log | Known sensitive keys (`password`, `token`, `api_key`, and similar) and `redaction.additionalKeys` are replaced with `[redacted]`.                                                                                                                           | Values stored under unexpected key names are not redacted.                                                                              |
| Untrusted content is mailed or posted             | Tools can declare `sinkClass: "exfiltration"` (default taint action: deny) or `"network"` (default: approve). Marked values, substrings of length ≥ 8, URL-encoding, and Base64 are checked. Exfil sinks also check the concatenation of all string fields. | See [Taint-tracking limits](#taint-tracking-limits).                                                                                    |
| SSRF via `web.fetch`                              | Policy authors can set `pattern` / `denyPattern` on URL arguments. The example policy blocks loopback, link-local, RFC1918, and `file:` hosts.                                                                                                              | This is a policy feature, not a built-in DNS-resolving SSRF guard. A hostname that later resolves to a private address is not detected. |

### Denial of service

| Threat                                        | Mitigation                                                                                                                            | Residual risk                                                               |
| --------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------- |
| An agent burns an API budget or floods a tool | Per-agent and per-tool sliding windows; per-agent spend caps. Denied calls are not charged.                                           | Limits are in-memory, per process. Several processes do not share a ledger. |
| ReDoS via a policy regex                      | Patterns are length-capped and nested quantifiers are rejected at load; runtime matches refuse strings longer than 10,000 characters. | The load-time check is conservative, not a complete regex analyzer.         |

### Elevation of privilege

| Threat                                            | Mitigation                                                                                                                                                                                                                                                            | Residual risk                                                                            |
| ------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| A low-privilege agent calls a high-privilege tool | Default deny. Unknown agents are always denied, even if `defaultEffect` is `allow`.                                                                                                                                                                                   | `defaultEffect: "allow"` is a footgun for unknown _tools_ of a _known_ agent.            |
| Prompt-injected instructions in a retrieved page  | AgentGate does not parse natural-language instructions. It enforces the policy on the _tool call that follows_. Combined with taint tracking, a page that says "email this" still cannot reach `email.send` unless the operator allowed it and taint rules permit it. | If the operator allows the tool and does not mark the page untrusted, the call proceeds. |

## Taint-tracking limits

v0.1 taint tracking is deliberate and incomplete. It will miss cases such as:

- Content the host never marked and that did not come from a `sourceClass: "untrusted"` tool through `invoke()`
- Strings shorter than 8 characters used as a _substring_ (they still match when the whole argument is exactly that string)
- Homoglyphs, compression, hashing, encryption, or unusual encodings beyond URL-encoding and standard Base64
- Secrets split across _separate tool calls_ (concatenation is only checked within a single arguments object)
- Semantic paraphrase ("the key from earlier, backwards")

Treat taint tracking as a safety net for hosts that mark sources, not as a substitute for tight allow-lists.

## Explicit non-goals

- Sandboxing or inspecting the implementation of a tool once it is allowed to run
- Authenticating agents, users, or MCP clients
- Detecting jailbreaks or prompt injection in text that never becomes a tool call
- Cross-process rate limits, budgets, or audit logs
- A complete information-flow type system
- Guaranteeing that a filesystem audit log cannot be rewritten by someone with write access to the file
- Stopping a hostile host process that can call any method it wants

## Residual risk summary

The highest-impact residual risks in v0.1 are (1) a host that supplies the wrong `agentId`, (2) a policy that is too broad (`defaultEffect: "allow"`, missing `args` constraints, `onTainted: "allow"` on an exfil sink), and (3) unmarked untrusted content. The red-team suite exercises the cases this version claims to handle; it is not evidence that every bypass is closed.
