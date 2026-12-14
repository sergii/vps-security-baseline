# Phase B - evidence and outcome acceptance

Status: in progress. Phase A runtime gate passed (CI run 49381173963).

Implement and test the six canonical outcomes and exact 1 > 2 > 3 > 0 precedence using native Cinc reports and independently supplied control inventory. Cinc retains policy evaluation; Ruby only normalizes, validates coverage and aggregates. Keep fixtures synthetic. Verify the summarizer using packaged Ruby in the pinned image. Do not use real VPS credentials or create cloud resources.

Acceptance batches:
- B1: native JSON normalization, expected coverage, exception/waiver handling, exit precedence, safe summary output.
- B2: evidence gate controls, trusted identity/scope/freshness, privilege and applicability dependencies; missing and malformed evidence regressions.
- B3: orchestration, recoverable stage failures, report integrity and secret canaries, full integrated acceptance. No claim of Phase B completion until all criteria in ADR-002/003/004 are confirmed.

The actual provider and full VPS laboratory are still deferred. Molecule/Test Kitchen evaluation is tracked in TESTING.md for Phase C.
