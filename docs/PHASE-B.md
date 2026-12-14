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

## B1 closeout

[CI 49383561805](https://github.com/sergii/vps-security-baseline/actions/runs/49383561805) passed: 29 unit tests, 17 Phase A checks and nine real-native normalization cases. No production audit CLI yet.

## B2 implementation candidate

Cinc evidence profile validates synthetic JSON envelopes against independently supplied expected context (identity binding and privilege/applicability observations are fixture inputs, not live measurements). Separate integrity, availability and privilege controls express distinct outcomes; the summarizer maps only approved gate roles and exact dependency skip messages. It preserves independent violations. Applicability requires a successful allowlisted native assertion label; arbitrary skip text cannot authorize N/A. Native process integrity uses raw native assertion statuses, independent of gate normalization. Seventeen end-to-end fixtures and thirteen structural unit tests are wired into CI. No live provider or actual privilege preflight is claimed. The source path and exact assertion identity for production gates, safe collector projection, orchestration and report metadata are still open; B2/B3 must pass before Phase B completion.

## B3 first slice: fixture orchestration and finalization

`scripts/audit.sh --fixture SCENARIO` is deliberately restricted to synthetic runs. It invokes independent host and evidence Cinc processes, records native exit codes even when a stage fails, and finalizes through the pinned packaged Ruby. The trusted inventory is configured in the fixture adapter; fresh private run directories prevent stale report reuse. The summary includes run identity, timestamps, scope, expected controls, stage states, report hashes, findings and exit code; synthetic scope never claims full compliance. Eight integrated cases cover healthy, violation, missing evidence, either stage unavailable, malformed report, mixed failure and host-only. Nonexistent profile invocation is fault injection, not a live SSH outage test. Unit tests cover finalization, stale summary rejection and no raw assertion messages in summary. Full collector projection, canary across every persisted artifact, actual SSH privilege/preflight, exact assertion IDs and production scope remain open. Do not use the fixture runner for a real server. B2 and B3 remain pending CI.

## B2 first CI finding

[CI 49385138408](https://github.com/sergii/vps-security-baseline/actions/runs/49385138408): all 42 unit tests and the existing 26 Phase A/B1 acceptance checks passed. All B2 native profile runs failed to load (native 102, zero controls) because the control evaluation context could not resolve the library's EvidenceContract constant. This is an engine integration failure, not a successful evidence validation. The contract is now exposed via a registered InSpec custom resource. Re-run the complete B2 suite; do not accept B3 before B2 passes.
