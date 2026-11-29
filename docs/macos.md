# macOS Infostealer to SaaS Session Theft and Cloud

This path models a managed Mac as an enterprise asset. The adversary is not treated as a
consumer threat. The observable chain is execution, browser credential or session store
access, persistence, privacy-control abuse, SaaS session use, and cloud credential
creation.

```mermaid
flowchart LR
    E[Unsigned execution from a user cache] --> C[Browser credential store access]
    C --> P[Launch agent persistence]
    P --> T[TCC Full Disk Access]
    T --> S[SaaS session reuse]
    S --> K[Cloud access key creation]
```

## Telemetry

`telemetry/sources/macos-endpoint.yaml` models EndpointSecurity-style events:

- process execution with path, parent, code signature, and team identifier
- file open with sensitive path context
- launchd property list and program path
- TCC service, client, and authorization value
- Gatekeeper assessment and reason

The source does not collect browser credential contents. It records path and process
metadata only.

## Detections

| ID | Behavior |
|---|---|
| DET-END-005 | Unsigned execution from a user-writable cache path |
| DET-END-006 | Browser credential store access after unsigned execution |
| DET-END-007 | Launch agent persistence from a user-writable path |
| DET-END-008 | Full Disk Access granted to an unsigned process |

## Baseline and tuning

The fleet baseline model includes developer, executive, MDM, backup, and EDR activity.
The benign corpus excludes unsigned cache execution, browser login-data access,
user-writable launch agents, and unsigned Full Disk Access grants. The detection
trade-offs are documented in the runbooks.

## Investigation

`investigations/15-macos-infostealer-saas-cloud/` links the endpoint evidence to a SaaS
sign-in and cloud key creation. The evidence is synthetic and hashed.

## Gaps

- No live EndpointSecurity stream or fleet-scale telemetry.
- No browser token contents, memory capture, or malware reverse engineering.
- No MDM compliance attestation or notarization verification in the lab.
- Code signing and Gatekeeper detail vary by macOS release.
