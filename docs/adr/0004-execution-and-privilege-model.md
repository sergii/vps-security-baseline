# ADR-004: Execution and privilege model

- Status: Proposed (for maintainer review)
- Date: 2026-12-14
- Architecture: v3
- Scope: INV-05, INV-07, INV-08, INV-09; Phase A/B/C

## Context and problem statement

Read-only intent is not equivalent to enforced least privilege. Some effective-state controls need privileged observations, while partial failure must not prevent independent checks and final reporting.

## Considered options

- Run as root with unrestricted sudo (rejected as a default).
- Dedicated audit identity with explicitly scoped privileges and staged execution (chosen).
- Permanent target agent or automatic remediation (out of scope).

## Decision outcome

Use authenticated SSH with verified host identity and a dedicated audit account. Use explicit, reviewed command/resource privileges, constrained non-interactive sudo where needed, or a narrowly scoped trusted projection mechanism when arbitrary command access cannot safely be granted. No blanket `NOPASSWD: ALL`, general shell grants or unrestricted Docker socket access as default. Docker socket access can confer root-equivalent authority. Document any unavoidable elevated access and its threat model; do not claim technically enforced read-only if it is not enforced.

Preflight the actual observations required by selected controls, with non-interactive operation and checked exit statuses. `sudo -n true` alone does not prove authorization for `sshd -T` or firewall reads and may be denied by a valid command allowlist; check the exact approved read commands and paths. For SSH, verify effective daemon configuration and relevant `Match` contexts, not only a static file or one arbitrarily selected connection context. Fail privilege gates as ERROR and mark dependent controls accordingly. Unrelated stages continue. Never interpret a failed permission check as resource absence or non-applicability.

Read-only target contract: no changes to configuration, installed packages, service state, firewall rules or application data by the audit. No installations, remediation, restarts or persistent agent. Normal SSH/sudo/auth logs, accounting and normal read side effects are permitted. Phase C compares scoped before/after snapshots of configuration, package versions, service state and effective firewall rules (excluding volatile counters/fields), and documents concurrent changes; never weaken production for testing.

Makefile is a thin developer facade. `scripts/audit.sh` owns run creation, preflight, stage invocation, captured native status, and guaranteed finalization for recoverable failures. Use strict shell handling with explicit branches around expected nonzero statuses; never indiscriminately suppress errors. Independent stages run even after a failure. GitHub Actions calls the script directly for exact exit codes. PR CI uses fixtures without live credentials; real audits use trusted authorized contexts. The public network scan is independent of private SSH routing and verifies its own IPv6 connectivity.

Run `scripts/summarize.rb` using the verified packaged Ruby in the same digest-pinned Cinc runtime. No separate Ruby installation or application. Phase A discovers the executable path and checks the image entrypoint/overrides; do not assume a Habitat path. Mount reviewed code read-only, with scoped writable artifacts and only credentials required for each stage. Never pass tokens as visible command arguments or write secrets into reports. Mark supported sensitive inputs and verify actual output with canaries. Use restricted artifact permissions, sanitized projections and trusted publication only.

## Consequences

- Audits remain reproducible and usable ad hoc, post-deployment or scheduled.
- Privilege contracts depend on selected controls; inability to verify is explicit failure, not false compliance.
- Exact container execution mechanics and allowlisted sudo configuration must be validated in PoC; Phase C verifies real target non-mutation.

## Confirmation

- [ ] Phase A: packaged Ruby, read-only mounts, separate writable artifacts, native reporter/exit status.
- [ ] Phase B: permission denial, unavailable SSH and missing stage report return ERROR and retain independent findings.
- [ ] Phase B: exact script exit-code precedence; Make facade never claims to preserve numeric codes.
- [ ] Phase B: synthetic secret canaries absent from evidence and reports; failure paths do not publish stale results.
- [ ] Phase C: authorized target, effective SSH contexts, approved privilege model and before/after scoped state snapshots.
