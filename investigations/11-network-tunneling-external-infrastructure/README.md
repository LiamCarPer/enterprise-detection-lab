# Network Tunneling and Malware to External Infrastructure

## Scenario

A long TXT DNS query and a high-severity malware alert describe a synthetic network path from an endpoint to external infrastructure.

## Scope

Domains: network. Sources: zeek, suricata.

## Hypothesis

DNS tunneling or a malware signature alert indicates command-and-control or payload retrieval outside the modeled endpoint and identity sources.

## Evidence

See `meta.yaml` and the `evidence/` directory. Every evidence item is synthetic and hashed.
