# Backends and Translation

The repository executes a representative event-level slice on three backends and
translates every Sigma rule to two additional query formats.

```mermaid
flowchart LR
    F[Detection package fixtures] --> N[Normalize]
    N --> O[OpenSearch query]
    N --> D[DuckDB SQL]
    N --> K[Kusto KQL]
    S[Sigma rule] --> P[pySigma]
    P --> SPL[Splunk SPL]
    P --> E[Elasticsearch Lucene]
    O --> C[Conformance decision]
    D --> C
    K --> C
```

## Executable backends

- OpenSearch: all tested detections.
- DuckDB: seven event-level detections with `queries/duckdb.sql`.
- Kusto emulator: the same seven detections with `queries/kusto.kql`.

`edl backend conformance` loads each package fixture, normalizes it, writes the
documents to all three backends, and compares the returned case identifiers. The
supported slice covers endpoint, identity, cloud, macOS, and GCP behavior.

## Translated backends

`edl translation build` uses pySigma to write `queries/splunk.spl` and
`queries/elastic.json` for every detection. `edl translation check` validates parser
shape and JSON structure. Translation is not presented as behavioral equivalence on a
live Splunk or Elastic deployment.

## Semantic differences

| Behavior | OpenSearch | DuckDB | Kusto |
|---|---|---|---|
| Missing field | term or exists miss | NULL comparison | null dynamic value |
| Case sensitivity | keyword exact, text analyzed | exact string comparison | exact string comparison |
| Array matching | terms on keyword arrays | JSON extraction and LIKE | in or has_any |
| Full-text contains | match_phrase | LIKE | contains |
| Correlation | runner evaluates scenarios | candidates only | candidates only |

The conformance report states which detections are implemented on each backend. A
missing backend query is a documented gap, not a silent pass.

## Evidence

- `reports/backend-conformance.md`
- `reports/translation-report.md`
- `detections/*/queries/duckdb.sql`
- `detections/*/queries/kusto.kql`
- `detections/*/queries/splunk.spl`
- `detections/*/queries/elastic.json`
