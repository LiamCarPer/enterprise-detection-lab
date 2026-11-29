# Kubernetes Privileged Pod to Host Escape

## Scenario

A privileged pod, a shell inside a container, and a cluster-admin role binding describe a synthetic Kubernetes privilege path.

## Scope

Domains: kubernetes. Sources: kubernetes-audit, falco.

## Hypothesis

A privileged workload that spawns a shell and gains cluster-admin rights can lead to host or cluster compromise.

## Evidence

See `meta.yaml` and the `evidence/` directory. Every evidence item is synthetic and hashed.
