# Phase B - evidence and outcome acceptance

Status: in progress. Phase A runtime gate passed (CI run 49381173963).

Implement and test the six canonical outcomes and exact 1 > 2 > 3 > 0 precedence using native Cinc reports and independently supplied control inventory. Cinc retains policy evaluation; Ruby only normalizes, validates coverage and aggregates. Keep fixtures synthetic. Verify the summarizer using packaged Ruby in the pinned image. Do not use real VPS credentials or create cloud resources.

Acceptance batches:
- B1: native JSON normalization, expected coverage, exception/waiver handling, exit precedence, safe summary output.
- B2: evidence gate controls, trusted identity/scope/freshness, privilege and applicability dependencies; missing and malformed evidence regressions.
- B3: orchestration, recoverable stage failures, report integrity and secret canaries, full integrated acceptance. No claim of Phase B completion until all criteria in ADR-002/003/004 are confirmed.

The actual provider and full VPS laboratory are still deferred. Molecule/Test Kitchen evaluation is tracked in TESTING.md for Phase C.

## B1 implementation

Native normalization accepts independently configured profile/control IDs and assertion counts. Waivers must match an approved entry and active date; only actual run:false skipped results qualify. Exceptions, unknown skips, missing/duplicate/unexpected records and inconsistent native exit codes block green. Explicit empty dependency metadata aliases are allowed, never duplicate execution. Retain assertion statuses (including FAIL within ERROR) and use fixed reason codes instead of copying raw result messages. Aggregation recognizes all six canonical outcomes; actual evidence-gate and applicability classification is deliberately deferred to B2. B1 is a library plus integration harness, not yet a production CLI or complete summary envelope. CI runs its native integration against fresh Phase A output inside pinned Cinc. Unit tests run on host Ruby for developer convenience. Full secret projection, stage recovery, identity/TTL validation and precise assertion identity checks remain open.
