# Lessons

- Behavioral telemetry reveals tool and data access without collecting prompt text.
- A single agent session can cross identity, secret, and data boundaries.
- Agent inventory and tool trust must be maintained outside the model.

## Detection gaps

- No model-level prompt or completion inspection.
- No runtime attestation of the agent binary.
- Tool schema hashes are modeled, not verified against a registry.

## Telemetry gaps

- No model provider request logs.
- No egress proxy attribution for the agent process.
