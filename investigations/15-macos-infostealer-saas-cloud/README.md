# macOS Infostealer to SaaS Session Theft and Cloud Access

## Scenario

An unsigned process from a user cache reads browser credential stores, creates a launch agent, and is followed by a SaaS sign-in from a new device and cloud key creation.

## Scope

Domains: endpoint, identity, saas, cloud. Sources: macos-endpoint, okta-system-log, aws-cloudtrail.

## Hypothesis

Infostealer execution and browser credential access on macOS can lead to SaaS session replay and cloud credential persistence.

## Evidence

See `meta.yaml` and the `evidence/` directory. Every evidence item is synthetic and hashed.
