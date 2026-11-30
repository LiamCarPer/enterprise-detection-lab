# ADR 0005: Replay shadow before promotion

## Status

Accepted.

## Context

Passing authoring fixtures does not prove that a detection is stable against holdout
data, mutations, replay noise, or drift. Promotion needs evidence beyond a green fixture
run.

## Decision

Require a shadow run before production promotion. The run executes authoring fixtures,
an author-visible synthetic evaluation corpus, and the mutation suite. Recorded evidence
prerequisites. Promotion and rollback are audited.

## Consequences

- Lab-promoted candidates carry replay, holdout, mutation, and quality evidence.
- The shadow path is slower than a fixture-only run.
- The holdout corpus is small and synthetic, so it measures stability rather than
  production accuracy.
