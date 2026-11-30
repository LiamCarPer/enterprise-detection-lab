# Lifecycle and Ownership

Detections and investigations move through explicit states. A state change is a claim
about evidence, not a label on a file.

```mermaid
stateDiagram-v2
    [*] --> draft
    draft --> tested: fixtures and metrics pass
    tested --> shadow: holdout and mutation evidence
    shadow --> production: lab promotion gate
    production --> deprecated: replacement or reduced value
    deprecated --> retired: coverage gap documented
    tested --> deprecated
    tested --> retired
    production --> retired
```

## Required metadata

Every non-draft artifact declares:

- `owner`: an identifier present in `config/owners.yaml`.
- `backup_owner`: a second accountable owner.
- `review_date`: the next review date.
- `status`: one of draft, tested, shadow, production, deprecated, or retired.

Retired artifacts also declare `retired_reason` and `replaced_by`. Deprecated artifacts
declare `deprecated_reason`.

## Evidence by state

| State | Evidence |
|---|---|
| draft | Schema and package shape. |
| tested | Positive, negative, and benign fixtures pass. Metrics exist. |
| shadow | Tested evidence plus a holdout corpus and mutation results. |
| production | Lab-promoted only. Requires recorded fixture, holdout, mutation, drift, review, and owner evidence. No deployment is claimed. |
| deprecated | Reason and replacement path. |
| retired | Retirement reason, replacement, and a coverage-gap note. |

## Ownership

`config/owners.yaml` is the source of truth for owners, backups, contacts, and review
cadence. `edl lifecycle owners` generates `.github/CODEOWNERS` from detection metadata.
`edl lifecycle report` writes `reports/lifecycle.md`.

## Exceptions

Exceptions are time bounded and reviewed. An expired exception fails validation. Each
entry has an owner, narrow scope, change ticket, expiry, and compensating control.

## Promotion and rollback

`edl quality evidence` records actual holdout, mutation, and drift evidence.
`edl shadow promote` requires an eligible evidence profile, not merely nonempty metric
fields. `edl shadow rollback` returns the artifact to tested state. The audit trail is
written under `reports/shadow/`.

## Retirement

The retired `DET-END-009` package records a superseded egress heuristic and points to
`DET-END-002`. The retired package remains inspectable, but it is not counted among the
55 active detections.
