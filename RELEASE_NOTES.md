# v1.2.1 Release Notes

## Scope

v1.2.1 is a correctness patch for authority-enriched agent findings and the CMP-010
campaign instance. It preserves the 55-package detection ceiling.

## What changed

### Authority-enriched agent findings

- Added `reports/agent-authority-findings.md`.
- Existing agent detection IDs now reference authority-enriched findings from metadata and
  runbooks.
- Findings keep behavioral, authorization, operation, evidence, and lineage dimensions
  separate.
- Authorized operations are not reported as unauthorized access.
- Denied requests are not reported as successful unauthorized operations.
- Missing or conflicting evidence produces indeterminate or insufficient-evidence results.

### CMP-010 campaign repair

- Added a coherent insider-exfiltration scenario with consistent sender, mailbox, message
  identity, DLP scope, and denied approval.
- CMP-010 now validates all four steps.
- Campaign execution improved from 43 of 49 to 47 of 49 validated steps.
- The remaining two steps are unobservable by design: Kubernetes host escape and
  ransomware encryption.

## Validation

- `make check`: 991 tests passed, 77 deselected, 92.37 percent statement coverage.
- `make test-opensearch`: PENDING.
- Clean-clone reproduction: performed on the committed release candidate after evidence generation.
- Remote CI: not run; this is a local release candidate.

## Known limitations

- The six agent detection queries remain behavioral. Authority assessment is a separate
  finding-enrichment surface, not a query-level join.
- The authority producers remain a local synthetic simulation.
- No independently authored or unseen corpus exists.
- Response actions remain simulated.

## Inspect first

1. `reports/agent-authority-findings.md`
2. `reports/campaign-execution.md`
3. `reports/campaign-coverage.md`
4. `reports/agent-authority-evaluation.md`
5. `release/evidence/1.2.1/evidence.json`
