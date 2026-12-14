# ADR-001: Compliance engine and runtime

- Status: Proposed (for maintainer review)
- Date: 2026-12-14
- Architecture: v3
- Scope: Phase A, subsequent execution

## Context and problem statement

We need executable VPS security controls without maintaining a scanner, second compliance engine or standalone CLI. Host checks and external evidence require different execution targets, but one policy language and a reproducible runtime.

## Decision drivers

- Minimal maintenance, compatible open-source dependencies, deterministic execution.
- Agentless SSH where possible; no installation on the target.
- Native control metadata, explicit exceptions and structured reports.

## Considered options

- Cinc Auditor 7 / InSpec DSL in a pinned container (chosen).
- Serverspec, Goss, cnspec or OPA as alternative engines.
- A custom Go or Ruby scanner or multiple compliance engines.

## Decision outcome

Use Cinc Auditor 7 as the sole compliance engine. Collectors supply facts only. The host profile runs over SSH; the evidence profile runs locally within the auditor runtime. Keep two top-level executable profiles, configured through inputs and explicit waivers.

Resolve and verify an immutable Cinc image digest before running acceptance tests; do not silently fall back to a floating tag. Record the digest, platform and actual engine version. Pin DevSec dependencies to reviewed immutable revisions, selectively include controls in the host wrapper, and exclude or replace controls inconsistent with effective-state checks. Verify dependencies and licenses. Do not assume a resource exists in core InSpec 7; verify the selected resource packs and pin them if needed.

Mount profile source read-only and provide separate writable artifact/cache locations. Verify `--no-create-lockfile` with the selected distribution and dependency workflow. Prepare dependency locks before read-only execution if required. No host Ruby installation is required; locate and test the packaged Ruby interpreter for summarization inside the same pinned image.

Keep the accepted architecture frozen. A material change requires a superseding ADR with a concrete PoC finding or justified new requirement. Do not broaden initial scope to deferred engines/providers.

## Consequences

- Reuse mature control execution and reporting; avoid parallel security policies.
- Runtime and upstream profile compatibility must be validated rather than assumed.
- Image digest, dependency revisions and resource availability are not yet verified.

## Confirmation: Phase A

- [ ] Resolve the image digest and platform; verify actual engine and Ruby versions.
- [ ] Execute local fixtures with read-only profile mounts and writable reports.
- [ ] Capture real native JSON for pass, fail, skip, exception, waived and expired-waiver scenarios; record process codes independently.
- [ ] Verify valid waiver behavior including `run: false` using a harmless observable fixture.
- [ ] Verify wrapper inclusion/exclusion, dependency locks and required resources for planned controls.
- [ ] Run the summarizer with the packaged Ruby; no separately installed host Ruby.
- [ ] Validate remote transport against an authorized test target or fixture; real VPS acceptance remains Phase C.
