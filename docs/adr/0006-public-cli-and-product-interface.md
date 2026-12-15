# ADR-006: Public CLI and product interface

- Status: Proposed (for maintainer review)
- Date: 2026-12-15
- Supersedes the no-custom-CLI and Make-as-public-interface decisions in Architecture v3 and ADR-004 only for the invocation facade.

## Context

The current scripts expose laboratory workflows rather than a consumable production interface. Humans, trusted CI/CD, schedulers and AI agents should all invoke the same deterministic contract. The existing Cinc controls, evidence, normalization, and security invariants remain unchanged.

## Decision

Use `baselinectl` as a provisional executable name, subject to maintainer approval and namespace review. Keep the repository name unchanged. Add a thin Bash dispatcher in `bin/`; the existing Bash/Ruby execution code remains internal. No new language, AI engine, HTTP API, daemon or installation framework. Use checkout-relative invocation or put the checkout's `bin/` directory on PATH; copying or symlinking the executable alone is unsupported.

The initial implementation exposes `help`, `version`, `init [directory]`, `doctor`, and `audit --fixture SCENARIO`. `init` creates a non-active illustrative inventory without secrets, refuses overwrite, and requires an existing directory. `doctor` checks local prerequisites only, including the configured Docker daemon and cached pinned image; it does not pull images or contact audit targets. `audit --fixture` delegates to the existing fixture runner using `exec` and preserves its exit code. Live invocation, inventory loading, and production reports are unavailable, not simulated. Unknown commands and unsupported live operations fail nonzero.

## Future production contract (not implemented)

- `baselinectl audit TARGET --scope host|full` selects an explicitly authorized inventory entry, policy and scope. No default live target or guessed provider.
- Inventory: versioned target IDs, SSH endpoint, trusted identity, provider and provider resource ID, policy reference. Policies use InSpec inputs and explicit waivers. Credentials come from scoped SSH and cloud read-only access outside tracked configuration.
- The orchestrator validates inputs, binds target identity, runs independent host/workload/provider/network stages as required, and finalizes native reports through the existing normalization code. No new policy engine. A required missing stage never passes.
- Public output: versioned summary JSON, stable control IDs, existing exit codes 0/1/2/3 and documented scope. Usage errors use 1. Make remains a developer convenience, not a CI contract.
- Manual existing-server audit, post-deployment, and scheduled audits are the v1.0 priorities. Greenfield gates after deployment; grayfield begins with read-only discovery and gap analysis. AI may interpret reports, but never determine a verdict or change the target without approval.
- Lab provisioning, TTL janitor, report diff, multi-provider support and vulnerability scanning are separate or deferred concerns. Production audit needs no cloud write credentials or remote ledger.

## Consequences and acceptance

Test argument validation, non-destructive init, missing local prerequisites, exact exit propagation, and refusal of live operations independently of Docker. Full fixture execution stays covered by existing acceptance CI. No full compliance or release readiness claim until live target execution, authoritative coverage and real-server acceptance are verified.
