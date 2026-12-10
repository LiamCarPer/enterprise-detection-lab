# AI Agent and MCP to Non-Human Identity and Data Access

This flagship treats an AI coding agent as a non-human identity with tools, data access,
and destinations. The detections use observable runtime events, not prompt or completion
text.

```mermaid
flowchart LR
    U[Untrusted content] --> A[Agent session]
    A --> T[Untrusted or sensitive tool]
    T --> S[Secret access]
    S --> D[High-sensitivity data access]
    D --> X[External destination]
```

## Telemetry

`telemetry/sources/ai-agent-runtime.yaml` models OpenTelemetry GenAI and OCSF-style
activity:

- session start with agent identity, owner, host, and environment
- content ingestion with source and trust
- tool invocation with name, source, trust, and schema hash
- secret access with a name and allowlist decision
- identity change with a privilege flag
- data transfer with sensitivity, record count, bytes, and destination
- MCP server registration with trust and new-server state

The source deliberately does not collect prompt text, completion text, or model output.

v1.1.0 adds independent authority evidence from `agent-identity`, `agent-tool-gateway`,
`agent-policy`, `agent-resource`, and `agent-egress`. The lineage engine reconstructs the
delegation chain and the assessment separates behavioral suspicion from authorization and
operation outcome. See [Agent Authority](agent-authority.md).

## Agent inventory

`config/agents.yaml` records approved agents, owners, environments, allowed tools, data
sources, destinations, and scopes. Detection filters compare runtime events with this
inventory where the field is modeled.

## Detections

| ID | Behavior |
|---|---|
| DET-AGT-001 | Untrusted content followed by an untrusted tool call |
| DET-AGT-002 | Shell execution on a production host |
| DET-AGT-003 | Secret access outside the allowlist |
| DET-AGT-004 | New MCP server from an untrusted source |
| DET-AGT-005 | Agent identity privilege change |
| DET-AGT-006 | External transfer of high-sensitivity data |

## Investigation

`investigations/14-ai-agent-mcp-data-exfiltration/` links the agent session, untrusted
content, shell invocation, secret access, and external transfer. The evidence is
synthetic and hashed.

## Mapping

The detections map to MITRE ATLAS and OWASP Agentic Top 10 themes at the behavior level:
tool misuse, excessive agency, identity and privilege abuse, and data exfiltration. The
mapping is not a claim of model-level injection detection.

## Baseline and evaluation

The agent-session baseline includes approved sessions, trusted tools, allowlisted
secrets, internal destinations, and low-sensitivity data. The evaluation harness is the
same fixture, holdout, mutation, and replay pipeline used by every detection.

## Gaps

- No model provider request logs or prompt inspection.
- No runtime attestation of the agent binary or tool package.
- Tool schema hashes are modeled, not verified against a registry.
- MCP trust is platform metadata, not a signature verification result.
- External destination attribution depends on egress or proxy telemetry outside the lab.
