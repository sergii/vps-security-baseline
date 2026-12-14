# VPS Security Baseline — Architecture v3

Repository: [sergii/vps-security-baseline](https://github.com/sergii/vps-security-baseline)

Status: **Accepted architecture, pending implementation and PoC**  
Date: 2026-12-14  
Scope: personal open-source repository, not a commercial security product.

## 1. Purpose

VPS Security Baseline is a reusable, executable security specification for VPS infrastructure. It uses existing tools to verify actual infrastructure state against explicit security requirements, without creating a new scanner or compliance engine.

The primary use case is an on-demand, read-only, agentless (where possible) audit of an existing VPS. The same specification can be executed after deployment or on a schedule. Reports must be deterministic for equivalent evidence, machine-readable and useful to humans, CI and AI agents.

## 2. Scope and use cases

| Use case | Scope |
|---|---|
| UC-01: On-demand audit of an existing VPS | Primary; v0.1 onward |
| UC-03: Post-deployment security verification | v1.0 |
| UC-04: Scheduled security audit | v1.0 |
| UC-05: AI-assisted interpretation of reports and proposed remediation | Supported through AGENTS.md and JSON; no AI engine |
| UC-02: Infrastructure PR validation against disposable VPS | Deferred |
| UC-06: Multiple cloud providers | Deferred |

Initial platform: Ubuntu on Hetzner Cloud. A host-only audit may be run without cloud credentials but must not claim full baseline compliance. Full audit requires the evidence defined by the selected policy, including public network evidence where applicable.

No production VPS audit on every application PR. PR CI for this repository validates profiles, scripts, fixtures and regression tests. Real-server audits use trusted, authorized execution contexts.

## 3. Architecture

```mermaid
flowchart TD
    Trigger[Manual / Post-deploy / Scheduled] --> Make[Makefile]
    Make --> Orchestrator[scripts/audit.sh]
    Orchestrator --> Preflight[Target identity and privilege preflight]
    Preflight --> Host[Host profile over SSH]
    Preflight --> Collectors[Read-only collectors]
    Collectors --> Evidence[Sanitized evidence and provenance]
    Evidence --> Local[Evidence profile on local target]
    Host --> Cinc[Cinc Auditor 7: sole compliance engine]
    Local --> Cinc
    Cinc --> Reports[Native InSpec JSON reports]
    Reports --> Summary[scripts/summarize.rb]
    Orchestrator --> Summary
    Summary --> Output[summary.json and final exit code]
```

The host and evidence profiles run separately with the same pinned Cinc runtime. Host controls inspect live resources through SSH. Evidence controls evaluate externally collected facts using the local transport. Collectors do not issue security verdicts. The summarizer normalizes execution outcomes; it does not implement a second security policy engine.

| Layer | Responsibility |
|---|---|
| Makefile | Thin user-facing entry point |
| Orchestration | Run lifecycle, preflight, stage exit codes, artifact paths, best-effort completion of independent stages, final result |
| Collectors | Gather facts and record technical collection status, provenance and scope |
| Host profile | Evaluate live host configuration and resources over SSH |
| Evidence profile | Evaluate evidence validity, identity, freshness, scope and security requirements |
| Summarizer | Preserve native outcomes, normalize status semantics, check coverage, calculate overall exit code |

## 4. Technology decisions

| Component | Selected technology |
|---|---|
| Compliance engine | Cinc Auditor 7 / InSpec |
| Runtime | `cincproject/auditor:7`, pinned to a verified immutable digest before use |
| Security controls | InSpec DSL |
| Reusable controls | DevSec profiles, selectively included through a pinned wrapper; override or exclude incompatible controls |
| Host transport | SSH (Cinc/InSpec transport) |
| Hetzner evidence | hcloud CLI / read-only API |
| External network evidence | Nmap, independently executed from an authorized public vantage point |
| Collectors and orchestration | Bash, curl/jq where needed |
| Reporting | Native InSpec JSON plus a thin Ruby standard-library summarizer |
| Developer interface | Makefile |
| Automation | GitHub Actions or another trusted runner |
| Repository license | MIT for original code and specifications; third-party licenses retained |

No second compliance engine (cnspec, Serverspec, Goss or OPA). No custom CLI, Ruby gem or Go application. Trivy is deferred until after the PoC and remains outside the v1.0 required scope unless explicitly adopted.

## 5. Profiles and policy inputs

Two executable profiles:

- `profiles/host`: SSH, OS/security updates, host firewall, Docker and database controls. Selectively reuses DevSec and adds effective-configuration controls.
- `profiles/evidence`: evidence integrity and coverage gates, Hetzner firewall, external IPv4/IPv6 exposure, target identity checks.

Use InSpec inputs and waivers instead of a multidimensional profile framework. Initial input sets: `private.yml` and `production.yml`. Inputs express allowed public TCP ports, expected workloads/services, provider and required evidence. A private/Cloudflare Tunnel configuration may allow no public TCP ports; production allowances must be explicit, not assumed. Any unscanned ports/protocols remain outside verified coverage.

Waivers must be explicit, justified, time-bounded and traceable. A waived control is not a passed control.

## 6. Evidence contract

Collectors emit a thin JSON envelope for each evidence source, retaining sanitized native JSON/XML where useful. The envelope is not a security verdict.

Required information: source/collector and version, run ID, target identity, collection timestamp, technical status, scope, and data or a safe evidence reference. Example technical statuses: `ok`, `missing_credentials`, `env_unavailable`, `error`.

Evidence gate controls must reject absent, stale, malformed, partial or mismatched evidence as appropriate. For network evidence, verify completed scan, actual target and address family, covered ports/protocols, public vantage point and connectivity. Do not infer unscanned ports to be closed; `filtered` is not identical to `closed`. Use explicitly authorized targets and bounded scan rates.

Bind the SSH target, provider server ID and public addresses to the same intended VPS; do not assume the SSH address is the public address (Tailscale/NAT may differ). If the binding cannot be established, do not report compliance.

Freshness is evaluated against the current run and the applicable evidence requirements. Evidence from earlier runs is not silently reused. Formal JSON Schema validation is deferred; gate controls check required fields and validity in the initial implementation.

## 7. Result contract

Native InSpec JSON is the source of truth for executed control results. `summary.json` is a derived consumer-facing representation, preserving references to the native reports and evidence. Orchestration failures are recorded even if a native report was never produced.

| Status | Semantics |
|---|---|
| PASS | The control executed and sufficient valid evidence confirms the requirement |
| FAIL | Valid evidence confirms a security policy violation |
| SKIPPED | Explicit valid waiver; not a pass |
| NOT_APPLICABLE | Explicit and evidence-supported non-applicability |
| MISSING_EVIDENCE | Required evidence absent, stale, insufficient, inaccessible or not verifiably bound to the target |
| ERROR | Execution failure, malformed evidence, unexpected skip or invalid result |

Normalization rules:

- Treat skipped results as untrusted by default. Only recognized valid waiver metadata or explicit, evidenced non-applicability may normalize to SKIPPED or NOT_APPLICABLE.
- Gate failures distinguish missing evidence from technical errors. Dependent skipped controls inherit the gate reason; unrelated skips become ERROR.
- An unexpected exception or absent expected control cannot become PASS. Check the expected control inventory for the selected run.
- A layer passing cannot erase another layer's failing requirement. Preserve each layer's result independently.
- Partial execution must never produce a full successful audit. Preserve all available findings.
- Native status/waiver fields, skip semantics and process exit codes are to be confirmed against the pinned image in PoC A; do not hardcode assumptions from documentation alone.

Overall orchestration exit codes (our contract, not Cinc's native exit codes):

| Code | Meaning |
|---:|---|
| 0 | Required controls satisfied or covered by valid, policy-permitted exceptions/non-applicability |
| 1 | ERROR |
| 2 | FAIL |
| 3 | MISSING_EVIDENCE for a required control |

Precedence when several outcomes coexist: ERROR > FAIL > MISSING_EVIDENCE > success. All individual findings remain visible. A partial host-only audit can report success for its explicitly limited scope, not for the full baseline.

Artifacts per run:

```text
artifacts/<target>/<run-id>/
├── raw/                       # Sanitized native collector evidence and JSON envelopes
├── reports/
│   ├── host.json
│   └── evidence.json
└── summary.json               # Run metadata, findings, references, final verdict
```

Include run ID, target, timestamps, profile revision, pinned runtime identity, requested coverage, stage outcomes and evidence references in the summary. Store artifacts outside Git and restrict access. No separate manifest, database or dashboard.

## 8. Security and operational constraints

- Read-only audit: no installation, remediation, service restarts or target configuration changes by the auditor. Normal SSH/service logs may still be generated.
- Dedicated audit identity; explicitly documented sudo and Docker access requirements. Do not equate unrestricted root/Docker access with enforced read-only privileges. Insufficient privileges must produce an incomplete/error result, not a green report.
- Verify SSH host identity; use authorized, scoped credentials. Keep credentials off untrusted PR runners and out of command output/reports.
- Project only required security attributes before recording evidence. Do not record Docker environment variables, passwords, private keys or unrestricted command dumps. Sensitive inputs alone are not sufficient protection. Inspect native JSON for unintended sensitive output.
- Effective config over static files: inspect SSH defaults and applicable `Match` contexts, actual daemon invocation, effective firewall rules, sockets and Docker publishing.
- Host, cloud firewall and external exposure are independent checks. A cloud firewall may prevent public exposure while a host binding/publishing requirement still fails.
- External public scans must not travel through private Tailscale paths. Check IPv6 connectivity from the actual scan runner; unavailable IPv6 is MISSING_EVIDENCE when required.
- Pin Cinc image and reused DevSec profiles. Use `--no-create-lockfile` where required for read-only profile mounts and verify this in PoC. Verify resource packs and waiver behavior in the exact pinned version.

### Auditor invariants

| ID | Invariant |
|---|---|
| INV-01 | Missing evidence never becomes PASS |
| INV-02 | Unknown skip never becomes PASS |
| INV-03 | Stale evidence never becomes PASS |
| INV-04 | Evidence from another target never becomes PASS |
| INV-05 | Insufficient privileges never become PASS |
| INV-06 | A passing layer never cancels a failing layer |
| INV-07 | Partial execution never becomes a successful full audit |
| INV-08 | Secrets never appear in audit artifacts |
| INV-09 | Auditing does not modify target configuration |
| INV-10 | Every required control has an explicit outcome |

## 9. Proposed repository layout

```text
vps-security-baseline/
├── profiles/
│   ├── host/
│   │   ├── inspec.yml
│   │   └── controls/
│   │       ├── ssh.rb
│   │       ├── linux.rb
│   │       ├── docker.rb
│   │       └── databases.rb
│   └── evidence/
│       ├── inspec.yml
│       ├── controls/
│       │   ├── integrity.rb
│       │   ├── hetzner.rb
│       │   └── network.rb
│       └── libraries/
├── collectors/
│   ├── hetzner.sh
│   └── nmap.sh
├── inputs/
│   ├── private.yml
│   └── production.yml
├── scripts/
│   ├── audit.sh
│   └── summarize.rb
├── tests/
│   ├── fixtures/
│   └── acceptance/
├── docs/
│   ├── ARCHITECTURE.md
│   └── adr/
├── .github/workflows/
├── .gitignore
├── Makefile
├── AGENTS.md
├── README.md
└── LICENSE
```

Proposed interface (not implemented):

```bash
# Full authorized VPS audit
make audit TARGET=audit@my-vps PROVIDER=hetzner PROFILE=private

# Explicitly limited host-only audit
make audit-host TARGET=audit@my-vps

# Validate profiles and run regression tests
make lint
make test
```

## 10. PoC acceptance criteria

### Phase A (Phase 1): Engine acceptance

- Verified pinned Cinc 7 image starts; compatible Ruby runtime/executable is available for summarization.
- Read-only profile mount works; native JSON output is generated in a writable artifact directory.
- Actual status fields, pass/fail/skip/error exit codes and waiver metadata/expiration/run behavior are established by tests.
- Required resources and selected pinned DevSec controls are compatible; wrapper inclusion/exclusion is verified.
- Fixture-based engine acceptance tests run without requiring a production VPS.

### Phase B: Evidence semantics and fail-closed behavior

| Scenario | Expected outcome |
|---|---|
| Valid, fresh, matching evidence | PASS if policy is satisfied |
| Valid evidence confirms violation | FAIL |
| Missing API credentials or missing file | MISSING_EVIDENCE |
| Stale or incomplete evidence | MISSING_EVIDENCE |
| Required IPv6 connectivity unavailable | MISSING_EVIDENCE |
| Insufficient privileges | MISSING_EVIDENCE or ERROR, never PASS |
| Malformed evidence or unexpected execution error | ERROR |
| Evidence for a different target | Non-success; explicit target-mismatch outcome |
| Unknown skip | ERROR |
| Valid explicit waiver | SKIPPED |
| Verified non-applicability | NOT_APPLICABLE |
| Required control absent from report | ERROR |
| One layer fails while another passes | FAIL retained |
| Native report absent after failed stage | ERROR in summary |
| Sensitive input or simulated secret in source evidence | Not present in artifacts |

Phase B tests the summarizer, evidence gates, dependent skips and overall exit precedence. Both phases must pass before real VPS validation.

### Phase C: Real VPS acceptance (later)

On one authorized Ubuntu/Hetzner VPS, verify effective SSH configuration, security updates, Docker publishing and privileges, PostgreSQL/Redis binding and exposure, Hetzner firewall attachment/rules, public IPv4/IPv6 exposure and no target configuration changes. Include known insecure fixtures or controlled authorized test configurations; never weaken a production server for testing.

## 11. Roadmap and scope freeze

| Milestone | Deliverable |
|---|---|
| PoC | Phase A and B; engine and fail-closed semantics |
| v0.1 | On-demand Ubuntu host audit |
| v0.2 | Hetzner, Docker, PostgreSQL/Redis, independent Nmap IPv4/IPv6 evidence |
| v1.0 | Stable ad hoc, scheduled and post-deployment audits for Ubuntu/Hetzner |

Backlog only: UpCloud/OVHcloud, Trivy, Cloudflare and Tailscale API collectors, automated disposable VPS lifecycle, historical drift engine, MCP, additional scanners and backup restore automation. No commitment to implement them.

Non-goals: a commercial service, custom scanner or compliance engine, standalone CLI, web dashboard, automatic remediation or AI-generated security verdicts.

## 12. Decision record and implementation status

Architecture v3 is the agreed baseline for the next step. ADRs will be written separately before implementing PoC A/B. Exact runtime digest, native status semantics, sudo contract, collector mechanics and DevSec compatibility are implementation/PoC verification items, not established results.

No source code, tests, ADRs, GitHub commit or pull request are created by this architecture document. The GitHub repository is not modified.
