# Rejected and Retired Detection Ideas

Not every plausible idea becomes a detection. The catalog below records ideas that were
rejected or deferred, with the evidence that informed the decision. The machine-readable
catalog is `detections/rejected.yaml`.

## Rejected

### REJ-001: Browser extension install from any new publisher

The signal was too broad and depended on store popularity rather than observable
enterprise policy. It produced more benign hits than actionable alerts in the synthetic
baseline. Evidence: `lab/datasets/synthetic/benign-baseline/identity-signin.json`.

### REJ-002: Prompt text classification for injection

The lab does not collect prompt or completion text. A text classifier would claim a
capability the telemetry cannot support. The AI flagship uses observable tool, identity,
secret, and data events instead. Evidence:
`telemetry/sources/ai-agent-runtime.yaml`.

## Deferred

### REJ-003: Ransomware encryption by file extension alone

File-extension heuristics have no reliable benign baseline in the current endpoint
corpus and would overstate impact coverage. The campaign records the step as a
documented gap. Evidence: `campaigns/cmp-009.yaml`.

## Retired

### DET-END-009: Retired Office Egress Heuristic

The retired package modeled a broad Office-to-egress path. It was superseded by
`DET-END-002`, which models the parent-child execution chain without the broad egress
condition. The package remains inspectable and declares `retired_reason` and
`replaced_by`.
