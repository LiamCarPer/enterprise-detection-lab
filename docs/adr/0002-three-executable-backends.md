# ADR 0002: Three executable backends and two translated backends

## Status

Accepted.

## Context

A detection query that only runs in one engine hides semantic differences. A full
multi-backend implementation for every detection would add substantial maintenance cost
and would compete with the quality work.

## Decision

Execute a representative event-level slice on OpenSearch, DuckDB, and the Kusto
emulator. Translate every Sigma rule to Splunk SPL and Elasticsearch Lucene with pySigma.
Publish a capability matrix that states which detections have executable backend queries
and which do not.

## Consequences

- Semantic differences are visible and tested on the supported slice.
- Correlation detection remains a Python runner capability on OpenSearch.
- Backend coverage is intentionally partial, not implied to be complete.
- The nightly workflow can expand the matrix without changing the public contract.
