# ADR-005: Laboratory lifecycle

- Status: Proposed for maintainer review; implementation direction selected for C1.
- Date: 2026-12-14
- Scope: test laboratory only; architecture v3 and ADR-001–004 unchanged.

## Decision

Use OpenTofu for cloud provisioning, cloud-init for bootstrap, and Molecule/Ansible for configuration lifecycle when reusable roles are required. Retain Bash/Docker for the existing fast regression harness. The exact pinned Cinc image and independent result contract remain the only security verifier. Molecule is a lab development dependency, not a production auditor dependency. Keep the Test Kitchen experiment as a verified alternative; do not integrate its native Cinc or Docker plugins.

## Evidence and tradeoffs

Molecule [49390956715](https://github.com/sergii/vps-security-baseline/actions/runs/49390956715) and [49392396688](https://github.com/sergii/vps-security-baseline/actions/runs/49392396688) passed create/converge/idempotence/verify/destroy and exact Cinc SSH mutation outcomes. Test Kitchen [49393169229](https://github.com/sergii/vps-security-baseline/actions/runs/49393169229) passed the same outcomes and explicit idempotence after a Bundler bootstrap correction. Its reported lifecycle time was 35.84 seconds (excluding dependency bootstrap); no repeatable comparative benchmark is claimed. Both use an external pinned Cinc harness. Molecule has native idempotence and Ansible integration; Kitchen required local lifecycle hooks and a custom convergence check. The reviewed native Kitchen plugins do not meet our skip and no-published-port requirements. Compose is reasonable for container topology but does not replace configuration roles or real VPS provisioning. Neither PoC established live Hetzner integration, cancellation cleanup, or production network isolation.

## Consequences

No change to the production audit stack. Do not migrate passing A/B scripts just to standardize tools. Pin lab dependencies and retain independent cleanup and TTL ownership checks. C1 starts with mocked private infrastructure, not a cloud deployment. The live provisioning root, network guard, probe route and billing authorization are separate gates. See [research](../LAB-FRAMEWORKS.md) and [Phase C](../PHASE-C.md).
