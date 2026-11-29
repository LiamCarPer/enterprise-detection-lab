# AI Agent and MCP Tool Abuse to Cloud Data Access

## Scenario

An approved coding agent consumes untrusted content, invokes an untrusted shell tool, reads a secret outside its allowlist, and transfers sensitive data to an external destination.

## Scope

Domains: agent, cloud, saas. Sources: ai-agent-runtime.

## Hypothesis

Observable agent tool, identity, secret, and data-transfer events can reveal indirect prompt injection or MCP tool abuse without inspecting prompt text.

## Evidence

See `meta.yaml` and the `evidence/` directory. Every evidence item is synthetic and hashed.
