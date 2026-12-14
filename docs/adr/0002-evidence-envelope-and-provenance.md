# ADR-002: Evidence envelope and provenance

- Status: Proposed (for maintainer review)
- Date: 2026-12-14
- Architecture: v3
- Scope: INV-01, INV-03, INV-04, INV-08; Phase B

## Context and problem statement

A successful collector or existing file does not prove that evidence is complete, fresh, safe or from the intended VPS. Host, provider and network facts must describe the same target.

## Considered options

- Native collector output alone.
- A common JSON envelope plus sanitized native evidence where useful (chosen).
- A dedicated evidence database or formal schema framework (deferred).

## Decision outcome

Each collector emits a JSON envelope with `schema_version`, `collector` (name/version), `run_id`, `target_identity`, `collected_at`, `ttl_seconds`, `status`, `scope`, and `data` or a safe run-relative reference. Status is technical: `ok`, `missing_credentials`, `env_unavailable`, or `error`. It is never a compliance verdict. Retain projected/sanitized native output only when useful. Gate controls validate structure and scope; formal JSON Schema is deferred.

Create a trusted expected target descriptor before collection, from operator-approved configuration and independently authenticated sources. It contains the SSH endpoint and expected host-key fingerprint, Hetzner server ID and assigned public addresses/prefixes for the selected scope. Verify SSH against trusted known_hosts; never accept a newly observed key solely because collection succeeded. Correlate authenticated host identity with the provider server using verified instance identity or independently established mapping and address evidence; an SSH endpoint may be private. Compare network evidence with the exact expected public addresses and address family. An unverified binding is MISSING_EVIDENCE; a positive identity contradiction is ERROR. A run ID or a self-reported fingerprint alone cannot establish identity.

The trusted descriptor is passed to the profiles and included in `summary.json.run.target_identity`. A separate persisted manifest is unnecessary. Never derive the expected target solely from the evidence under test.

Require the current run ID, collection at or after run start, completion within the declared TTL evaluated at audit time, a valid UTC timestamp and scope coverage. The applicable TTL is bounded by the selected policy, not chosen by an untrusted collector. Reject future timestamps outside an explicit clock tolerance (default zero for fixtures; any production tolerance must be documented). Missing, stale, incomplete or unverifiably bound evidence is MISSING_EVIDENCE. Malformed data, unsupported envelope version, contradictory identity or technical collector error is ERROR. Preserve an independent verified violation even when other evidence is missing.

For public network checks, record actual target, address family, protocol, ports, scan completion and external vantage point. IPv6 requires working connectivity; unscanned ports are not closed, filtered is not closed, and no private route may be substituted for public exposure. Scan only explicitly authorized addresses at bounded rates.

Project security-relevant attributes before persistence or reporting. No tokens, credentials, Docker Env, private keys or unrestricted config dumps. Sensitive inputs are defense in depth, not a redaction guarantee. Avoid embedding raw command output in assertions; restrict artifact access, exclude from Git, and prevent unsafe artifacts from being published. Preserve native reports from safe controls without rewriting their outcomes.

## Consequences

- Collectors stay small and policy-independent; evidence gates own validity decisions.
- A missing identity or unsupported scan scope blocks a full successful audit.
- No separate manifest/database is needed; the summary carries run metadata.

## Confirmation: Phase B

- [ ] Valid matching, current evidence passes its gate; confirmed violation remains FAIL.
- [ ] Missing file/token, stale run/TTL, incomplete scope and unavailable IPv6 produce MISSING_EVIDENCE.
- [ ] Malformed JSON, invalid timestamp/version and contradictory target produce ERROR.
- [ ] Test private SSH address with distinct public IPv4/IPv6; test evidence from another VPS.
- [ ] Verify collector technical errors never become PASS.
- [ ] Inject synthetic secret canaries; verify they never persist in raw evidence, native reports or summary.
