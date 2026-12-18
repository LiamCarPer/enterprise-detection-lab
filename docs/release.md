# Release, Evidence, Deploy, and Rollback

The release path binds a source snapshot, evaluation evidence, and generated reports
without embedding the final commit hash in a file that contributes to that commit.

```mermaid
flowchart LR
    S[Source snapshot] --> D[Source tree digest]
    G[Gate execution] --> E[Detached evidence bundle]
    D --> E
    E --> M[Release manifest]
    M --> V[Fail-closed verification]
    V --> P[Simulated deploy]
    P --> R[Rollback]
```

## Source and evidence identity

- `source_tree_digest` hashes tracked implementation, contracts, fixtures, configuration,
  tests, and documentation. It excludes generated evidence and gate logs.
- The evidence bundle records artifact-group digests for source modules, schemas,
  detection packages, campaign instances, counterfactual suites, corpus manifests,
  environment identity, actual gate records, and a bundle digest.
- Environment identity records the platform, Python major and minor version, evaluator
  version, and lab version lock. It does not require an identical Python patch release.
- The release manifest references the source tree digest and evidence bundle hash.
- Verification recomputes the source tree digest, artifact digests, environment identity,
  bundle digest, required artifact set, and gate outcomes.

No digest proves trusted authorship. It proves that the evidence is bound to the covered
content and environment.

## Gates

`edl release gate` executes one command and records:

- command and gate name.
- exit code and status.
- start, finish, and duration.
- stdout and stderr digests.
- log path.

`make release-gates` records the required gates. `edl release evidence` builds the
detached bundle from those records. `edl release build` fails if required evidence or
artifacts are missing.

## Deploy and rollback

`edl release deploy` verifies the manifest and writes a simulated deploy record.
`edl release rollback` writes a simulated rollback record. Neither command changes an
external system.

## Changelog

`edl release changelog` uses the explicit range `v1.0.1..HEAD`, not the last 50 commits.

## Evidence

- `release/evidence/1.3.0/evidence.json`
- `release/manifest.json`
- `reports/campaign-execution.md`
- `reports/correlation-audit.md`
- `reports/counterfactual-results.md`
- `reports/agent-authority-assessment.md`
- `reports/agent-authority-evaluation.md`
- `reports/agent-authority-findings.md`
- `reports/oauth-authority-lineage.md`
- `reports/resource-economics.md`
- `reports/correlation-conformance.md`
- `docs/automation.md`
- `reports/workload-smoke.md`
- `reports/workload-functional.md`
- `reports/streaming-smoke.md`
- `reports/streaming-functional.md`
- `reports/detection-health.md`
- `reports/shadow-comparison.md`
- `reports/activation-state.md`
- `lab/datasets/corpus.yaml`
- `reports/gates/`
- `reports/release-deploy.json`
- `reports/release-rollback.json`
- `CHANGELOG.md`

## Limits

The release path is a reproducibility and review exercise. It does not model a package
registry, artifact signing, staged rollout, or multi-region deployment. Local release
candidates are not pushed or published without explicit authorization.
