# Security acceptance laboratory

Status: accepted testing design; cloud implementation deferred until Phase C.
Architecture v3 and ADR-001–004 remain unchanged.

## Goal

Prove the auditor detects known violations, accepts corrected configurations, and refuses to pass incomplete evidence. Test the audit system rather than merely running it against a healthy server.

| Layer | Scope | Trigger |
|---|---|---|
| A | Pinned Cinc runtime, isolated synthetic profiles, native JSON, waiver semantics | Every baseline PR (no credentials) |
| B | Evidence gates, outcome normalization, expected coverage, provenance and secret canaries | Every baseline PR (fixtures) |
| C | Two identical disposable Ubuntu VMs, same policy, secure and deliberately noncompliant variants | Manual trusted run / pre-release |
| D | One controlled mutation at a time | Optional, after C |

## Phase C design

Use the same immutable Ubuntu image, package versions, base configuration, policy inputs and auditor revision for both targets. Apply separate configuration deltas. Keep expected outcomes in version-controlled files independent of actual output. Compare exact control IDs and statuses, not merely a total of ten failures; reject unexpected missing, error or skipped results. Record native reports and before/after configuration snapshots. An expected insecure audit exit 2 is a successful laboratory test; the hardened audit must exit 0 with full declared coverage. Phase B fixtures separately verify incomplete evidence.

Proposed initial cases: effective SSH password/root settings, updates, host firewall, container privileges, PostgreSQL/Redis binding, provider firewall attachment, and IPv4/IPv6 network scope. Confirm each case's exact expected control set as implementation lands. A passing cloud layer must not erase a host failure. Use only synthetic data and benign listeners, on an isolated network or with a trusted probe-source allowlist; never expose intentionally weak SSH or databases to the Internet. A probe-source allowlist tests that specific vantage, not universal public reachability. Use a distinct isolated guard boundary for unsafe host configurations; provider/exposure negatives must use harmless listeners or controlled fixtures. Keep private administration separate from the external probe. No production credentials or targets.

## Proposed platform and lifecycle

- Phase A/B: Docker and GitHub-hosted Linux runners; no paid VPS required.
- Local system integration: optional Multipass VMs; Docker alone cannot validate all VM/kernel/firewall behavior.
- Phase C: Hetzner Cloud ephemeral VMs, OpenTofu + cloud-init (Ansible only if needed), trusted dual-stack external probe. Contabo may suit a persistent lab, not the initial disposable workflow. Render is not a general VPS target.
- Create resources in a dedicated lab project with run IDs, resource caps and bounded scan scope. Verify readiness and expected identities. Audit both targets. Save safe artifacts, destroy resources even on failures, and use an independent TTL janitor to cover cancellation or runner loss. Require explicit approval before paid cloud runs; no provider credentials in untrusted PR jobs.

Proposed future interface: `make lab-up`, `make lab-test`, `make lab-down`, `make lab`. These commands are not implemented in Phase A. No new audit engine, automatic remediation product, or provider support is introduced.

## Research backlog: lab lifecycle frameworks (before Phase C)

Evaluate [Ansible Molecule](https://github.com/ansible/molecule) and [Test Kitchen](https://github.com/test-kitchen/test-kitchen), alongside the existing Bash/Docker approach and Docker Compose. Do not adopt either framework during Phase B. These are potential laboratory orchestrators, not additional compliance engines. Cinc remains the sole security verifier.

Compare maintained releases, licensing, dependency footprint, support for Ubuntu containers and real VMs/Hetzner (including external OpenTofu provisioning), reusable Ansible roles, native Cinc reporter and exact exit-code preservation, SSH identity verification, secure/insecure and single-mutation scenarios, idempotence checks, parallel isolation, deterministic cleanup including canceled jobs, artifact collection, reproducibility of image/package/dependency versions, and local/CI developer experience. Test Kitchen's InSpec verifier compatibility with pinned Cinc must be demonstrated, not assumed. Check Molecule's supported provisioner/driver and external verifier interfaces. Measure actual runtime and compare maintenance burden against the current scripts.

Acceptance of this research: document a small end-to-end spike for each viable candidate using the same existing SSH permissions mutation; both positive and negative targets must match exact expected controls and leave no resources or credentials behind. Record a decision before Phase C provisioning implementation. Prefer the simplest existing tool that meets the requirements; no commitment to either framework. Keep full VPS-only checks separate from container checks.

## Research progress

See [LAB-FRAMEWORKS.md](LAB-FRAMEWORKS.md) for the dated source-based comparison and executable research spikes. Phase B synthetic acceptance is complete. No framework adoption or cloud provisioning decision is made until the applicable spikes and lifecycle review are complete.

Molecule passed its practical spike. Test Kitchen's default plugin path has source-level mismatches with isolation and skip semantics; its external lifecycle spike is now implemented, pending CI. See LAB-FRAMEWORKS.md for the exact reviewed revisions and evidence.

Phase C0 design and the proposed ten-case inventory are now tracked in [PHASE-C.md](PHASE-C.md). This is a design-only step; framework adoption, implementation and paid live execution remain gated.
