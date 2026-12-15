# Phase C - Real VPS laboratory acceptance

Status: C1 and C2 acceptance merged; C3 collector fixture acceptance in progress. Live runs blocked on explicit billing/target authorization. Date: 2026-12-14.

Architecture v3 remains unchanged. Phase A/B synthetic acceptance passed. This laboratory tests the auditor, not a production hardening product. No real target is weakened. Do not execute a cloud apply from untrusted CI.

## C0 - lifecycle design and acceptance inventory

Use two disposable Ubuntu Server 24.04 LTS VMs with matching immutable base image, architecture, package manifest, resource class, policy and auditor revision. The hardened and noncompliant targets differ only by documented deltas. Build the common base first; compare package/config manifests before applying deltas. Record image identity and actual provider region, platform and versions. Do not treat a rolling image alias as immutable.

OpenTofu owns cloud resources and their dependencies. cloud-init bootstraps the audit account and readiness; configuration roles manage lab deltas, subject to the framework decision. Cinc remains independent and read-only. Keep credentials and state private, never upload raw state, and separate lab configuration privileges from audit privileges.

Use a dedicated disposable project, exact ownership/run labels, bounded resource counts, explicit expiration, trusted private administration, and a separate immutable guard boundary. A deliberate noncompliant host setting must not remove that guard. No publicly reachable weak SSH, real databases, sensitive services or production data. Test public exposure only with explicitly authorized harmless listeners, limited source addresses and ports; document that probe-vantage result rather than claiming universal reachability. If IPv6 is unavailable, report required missing evidence rather than passing. Do not substitute a private route.

## Proposed ten-case acceptance inventory

These are reserved scenario IDs and intended policy outcomes, not implemented Cinc control IDs. Map each case to exact profile-qualified controls and assertion labels before live execution. A hardened run must pass every applicable required control; the noncompliant run must have exactly the declared failures, with no extra ERROR, missing evidence, waivers or unverified skips. Cases that cannot safely be isolated must remain synthetic until the guard design permits them.

| Case | Required observation | Noncompliant delta / safe test boundary |
|---|---|---|
| C01 | Effective SSH password authentication | Private isolated administration fixture only |
| C02 | Effective SSH root login policy | Private isolated fixture, no usable root credentials or public access |
| C03 | SSH configuration file permissions | Exact existing 0600/0644 mutation |
| C04 | Security update configuration/state | Deterministic lab-only update policy delta, no intentional deployment of vulnerable packages |
| C05 | Effective host firewall policy | Dedicated benign listener, independent outer guard retained |
| C06 | Container privilege policy | Disposable benign container; no sensitive host mounts or unrestricted host access |
| C07 | Container publishing policy | Benign listener bound outside approved local policy; outer guard retained |
| C08 | PostgreSQL binding policy | Synthetic service, no data or public database reachability |
| C09 | Redis binding policy | Synthetic service, no data or public database reachability |
| C10 | Provider firewall and external scope policy | Controlled benign listener and independently authorized external probe; preserve outer guard |

C10 may map to separate provider and IPv4/IPv6 controls. Do not force exactly ten failed controls if a single scenario intentionally has multiple assertions or controls: require the exact independent expected set. All ten cases require one-to-one mutation mapping or documented shared dependencies. The external guard is never part of the insecure delta. Separate coverage of provider firewall attachment, rule scope, both address families and denied/missing credentials; not all of those belong to the ten policy-violation cases.

## Execution batches and acceptance

C1 (offline IaC): select lab lifecycle approach after both research results. Implement OpenTofu configuration with pinned provider and lockfile; test format/validate, mock plans, resource caps, private administration and guard invariants with no credentials. No apply workflow enabled by default.

C2 (host audit): replace fixture-only host inventory with effective SSH/OS/container/database controls, prove exact read-command privileges and SSH trust, verify scoped before/after target snapshots. Include a real isolated SSH outage test; do not treat missing-profile simulation as equivalent. Do not make policy checks depend on configuration playbooks.

C3 (collector adapters): read-only Hetzner and external Nmap facts with independent expected identity and actual collection times, safe typed projections and canaries per adapter, exact destination/family/ports/vantage and explicit handling of filtered/unscanned states. No live provider credentials in fixture tests.

C4 (authorized full lab): require explicit approval of maximum resource count, TTL and spend, verify readiness, then audit hardened and noncompliant targets with identical policy. Require exact expected outcomes, compare scoped before/after state (excluding documented volatile counters/logs), publish only safe artifacts, destroy on normal success/failure and verify zero owned resources. A separately scheduled TTL janitor covers runner loss; it must operate only on explicitly owned lab resources. Do not run paid infrastructure without authorization.

C5 (closeout): record actual versions, report hashes, scope and CI evidence, outstanding limitations and remaining production controls. The synthetic Phase B closeout is not proof of real VPS readiness. No release or merge decision is implied.

## Blocking decisions

- Kitchen rerun passed; [ADR-005](adr/0005-laboratory-lifecycle.md) records the proposed laboratory decision.
- Verify provider/version pins and actual private networking/guard implementation in offline tests.
- Confirm the exact independent identity trust bootstrap and external dual-stack probe source before any live audit.
- Approve paid cloud usage separately. No token, cloud project, VM or firewall has been created by this design.

## C1a - mocked private pair

The offline root models two private-only targets on separate networks with matching image ID, fixed example cx23/hel1 and ownership/expiry labels. OpenTofu 1.13.11 and hcloud 1.71.0 are pinned using upstream release checksums. CI installs dependencies with a readonly Linux-amd64 provider lock and runs format, validate and four mocked plan tests with a cleared environment and loopback-only provider endpoints. No cloud API or apply command. This is the first slice only: expiry validation is syntactic, management access, cloud-init, guard firewall, public probe, real snapshot ID and actual cleanup remain unimplemented. Do not use the offline root as a live module. CI pending.

## C1a first CI finding

[Run 49394610427](https://github.com/sergii/vps-security-baseline/actions/runs/49394610427) verified the OpenTofu ZIP checksum, formatting, and signed hcloud 1.71.0 installation using the committed zh hash. Validate then rejected the unpacked provider because the readonly lock contained only the ZIP hash. Mock plans did not run. Main regression [49394610290](https://github.com/sergii/vps-security-baseline/actions/runs/49394610290) passed. A temporary explicit bootstrap flag now obtains the canonical h1 hash from the signed registry package via providers lock, checks that the original zh remains, exports the candidate before validation, and reinstalls with readonly lock. Review and commit the generated lock, then remove the bootstrap flag from CI and repeat in strict readonly mode. Do not bypass provider checksums or claim C1a completed before that run passes.

## C1 acceptance batch candidate

The candidate lock is copied from actual CI artifact 16808284904 (run 49395392857); the original upstream ZIP hash remains. That run reached schema validation but the provider rejected the dummy token length. Corrected the dummy token without enabling cloud access. The bootstrap lock-generation path is removed; only strict readonly init remains. C1 now adds the two independent public ingress guard resources, identical cloud-init with separate lab admin and audit public keys, bounded lease timestamps and negative plan cases, actual rendered cloud-init schema checking, pure expired-owned-resource selection, and a simultaneous two-container private SSH and isolation/cleanup test. These tests are offline and local analogues, not actual VM boot, Hetzner routing/firewall enforcement or provider janitor execution. Admin sudo is for disposable lab configuration only; audit has no sudo. The real trusted management path and dual-stack probe, live TTL janitor, image/package reproducibility and live non-mutation are gates for later implementation. Do not mark C1 complete or promote this branch until all checks on the candidate pass. No apply, paid resource or provider credentials.

Candidate run 49403006214 stopped at formatting before plans. Formatting corrected and diff enabled for diagnostics. The batch now explicitly runs a second private pair that exits with code 42 after both targets are created, and independently inspects all named resources after the EXIT trap. This is local failure cleanup, not a live cloud janitor.

Run [49403262436](https://github.com/sergii/vps-security-baseline/actions/runs/49403262436) passed strict readonly initialization, schema validation, nine TTL tests, two verified private SSH sessions, cross-network isolation and both normal/error cleanup. Mock planning failed because randomly generated string IDs were not convertible to numeric network IDs. Override only computed IDs with distinct numeric strings and assert guard/subnet attachments. Cloud-init schema rendering follows the plan tests and has not yet run.

## C1 closeout

PR #1 merged into phase-a (bc158416e6db87f7342e609652ec05dc013360e7) after green push and PR C1/A/B checks. C1 offline scope: seven mock plans, nine lease tests, rendered cloud-init schema, trusted private SSH, cross-network isolation and normal/error cleanup. Real provider operations remain deferred.

## C2 host container acceptance candidate

The host profile now reads effective on-disk SSH configuration via the actual privileged sshd -T command plus independently specified Match contexts, config mode, effective APT periodic settings, and TCP listener scope. The independent inventory verifies exact labels, gate skips and canonical outcomes. Two internal-network containers share a base and have separate keys, no public ports and no usable password/root credentials. Configuration mutations are lab-only. The read-only auditor never changes target configuration. The fixture verifies scoped config/package/listener snapshots, exact sudo grants (unrelated sudo denied), actual privilege denial, actual SSH outage and cleanup. The test checks TCP port exposure, not PostgreSQL/Redis process identity or service configuration; harmless listeners stand in for the ports. Daily APT settings are not proof of installed security patches or timers. sshd -T reads effective on-disk configuration, not independent proof of the daemon's loaded configuration; fixture starts the daemon with the tested file. Actual host firewall, Docker workload policy, service identity/config, VM boot and live privilege contracts remain open. Do not mark C2 complete from this candidate alone. CI pending.

First C2 CI [49405207358](https://github.com/sergii/vps-security-baseline/actions/runs/49405207358) executed the real SSH profile and verified exact hardened PASS, six noncompliant FAILs, privilege denial ERRORs and unchanged scoped snapshots. Outage returned native exit 1 with Socket::ResolutionError and no report, but the verifier failed to recognize that diagnostic. Recognize the actual observed failure and make the next outage more specific by stopping sshd without disconnecting the network. Tighten the input IP character allowlist. C2 remains open.

## C2b host observations candidate

C2a [49405494769](https://github.com/sergii/vps-security-baseline/actions/runs/49405494769), A/B and C1 regression passed. The next candidate replaces placeholder listeners with actual empty PostgreSQL and Redis services in isolated containers, compares live SHOW/CONFIG GET binding observations to TCP listener observations, and reads the kernel nftables ruleset using a fixed read-only root-owned adapter. The host fixture has NET_ADMIN only for the isolated network namespace and configuration setup; audit has no general sudo, no Docker socket. The firewall control covers existence of drop-policy input base chains for both families, not full rule evaluation. Snapshot includes service configurations and effective binding/ruleset. Denied adapter reads must be ERROR, never absence. Docker Engine workload inspection is a separate forthcoming stage. No production or cloud target.

Docker Engine candidate checks actual inspect records for two running harmless workloads without published ports and two created-but-never-started port mapping configurations. The fixture manager validates expected container IDs and projects only typed HostConfig fields; Cinc receives no Docker socket, no raw inspect, no environment or secrets. The strict workload privilege policy requires no privileged flag, no-new-privileges and cap-drop ALL without additions. Publishing policy checks configured loopback addresses, not reachability; the non-loopback mapping is never activated. The Engine is the hosted lab runner, not a nested target daemon. Missing projection is ERROR. Live target Docker inventory/binding and provider-safe adapter remain required before production compliance claims. Both C2b stages pending CI.

First extended host run [49406970388](https://github.com/sergii/vps-security-baseline/actions/runs/49406970388) detected that the PostgreSQL fixture mutation had not applied: dash does not expand the glob in the redirection target. The hardened case passed and the independent inventory rejected the noncompliant case because both PostgreSQL controls remained PASS. Fix the version-specific path and fail-fast fixture shell; do not change expected results.

## C2 closeout

PR #2 merged at 46b5c575b6628d2b3b0a76148b08bebe5fa6ec06 after all six push and PR workflows passed. The C2 container acceptance scope is complete, not actual VPS readiness. Firewall coverage is default chain policy only; Docker inventory is fixture Engine configuration; service bindings are real but isolated. Actual VM scope and privilege confirmation remain open.

## C3a collector acceptance candidate

Read-only HTTP GET against a loopback-only Hetzner API simulator; compare server ID, IPv4 and IPv6 prefix to independent expected descriptor, project attachment ID/status and ingress-rule count only. Strict policy: exactly the required applied guard, no ingress rules. No real API credentials or live API endpoint. Actual dual-stack Nmap scans are restricted to two loopback ports on the disposable runner; no external probe claim. Explicit port observations are kept; aggregated extraports are deliberately not inferred. Separate per-port availability gates retain an independent open-port FAIL even if another port is filtered or unscanned. Test real HTTP authorization denial, real Nmap results plus deterministic XML cases, stale/malformed/contradictory evidence, missing file/token, unbound identity, and unavailable collector. Synthetic secret canary is kept outside all published evidence; check native logs and summaries before publication. The fixture context is independently generated before collection, but live provider-to-SSH identity binding and external probe routing are not yet implemented. C3a pending CI; do not claim real cloud readiness.

## C3 provenance refinement candidate

Each scenario now creates a shared run ID and start time for all three independent layers; the real scan contexts are prepared before the first command and the completion timestamps are captured immediately after the respective Nmap process, not at XML parsing time. Synthetic scenarios create separate current-run descriptors and request fresh mock API observations. Add wrong-run, detached guard, pending attachment and actual wrong server ID response cases. The provider transport also has an explicit fixed HTTPS endpoint path with peer verification and bounded GETs only, but there is no live entrypoint or live test. The fixture still uses loopback transport. Nmap scope remains loopback only; authorized public execution and cross-layer real target binding remain gated. No production readiness claim.

First collector CI [49416864468](https://github.com/sergii/vps-security-baseline/actions/runs/49416864468) passed 14 native Cinc scenarios using Nmap 7.98 and the HTTP fixture; canary was absent. The follow-up adds actual verifier-time freshness (maximum fixture TTL 300s), duplicate JSON rejection, exact Nmap scaninfo protocol/type/port scope, explicit distinction between connectivity unavailable and technical scan error, and a cross-layer shared-run integrity control. Five additional negative scenarios cover invalid calendar time, contradictory trusted run contexts, duplicate envelope fields, wrong native scan scope and technical scanner failure. CI pending. The run context gate does not substitute for real cross-provider identity binding.

## C3 strict JSON parser regression

[Run 49417098280](https://github.com/sergii/vps-security-baseline/actions/runs/49417098280) passed 18 cases. [Run 49417332323](https://github.com/sergii/vps-security-baseline/actions/runs/49417332323) rejected the candidate because the actual pinned Cinc runtime accepted an envelope containing duplicate JSON keys despite the Hash subclass override. The fix uses a non-Hash object with explicit insertion and recursive unwrapping for both API responses and evidence/context parsing, with added nested duplicate and actual HTTP duplicate-ID cases. A contradictory shared-run descriptor now blocks all dependent layers rather than allowing individually valid-looking findings from incompatible runs; the negative fixture includes an open-port observation to test this. Expected duplicate-field ERROR is unchanged. No policy relaxation or credential use. The expanded 25-scenario suite is pending CI.

Run [49418042407](https://github.com/sergii/vps-security-baseline/actions/runs/49418042407) again rejected the duplicate-field case; all three other workflows passed. Upstream [ruby/json issue 954](https://github.com/ruby/json/issues/954) documents that newer parsers build a Hash before invoking object_class callbacks, so even a non-Hash wrapper cannot observe duplicates. Use native allow_duplicate_key: false where verified by runtime probes, otherwise permit the legacy insertion hook only if it rejects plain and escaped nested duplicate keys and accepts valid JSON. If neither works, fail closed. Test both parser implementations in both host and pinned embedded Ruby before the 25 native Cinc scenarios. Do not alter expected outcomes. CI pending.

## C3 closeout evidence

[Run 49420319375](https://github.com/sergii/vps-security-baseline/actions/runs/49420319375) passed all 25 native scenarios and strict parser runtime checks on both host Ruby 3.3.8 / JSON 2.7.2 and embedded Ruby 3.4.11 / JSON 2.21.2. All four push workflows passed. The live provider and public vantage are still untested.

## C4a first integration slice (composite laboratory surfaces)

The finalizer now reads report and process metadata independently, bounds file reads, rejects symlinks and duplicate JSON keys, retains valid native findings on missing exit metadata while failing closed, and publishes summaries without overwriting an existing file. The composite acceptance runner executes all three existing harnesses from a fresh git archive under one parent run ID, preserving their independent expected inventories and wrapper exits. Seven cases combine healthy, noncompliant, mixed, missing exit, missing report, duplicate native report and actual SSH outage results. Only normalized summaries are published; report references and digests refer to private, ephemeral native reports. This is deliberately an orchestration integration slice, not proof of one target identity: host containers, runner Docker, simulated provider and loopback network observations are distinct surfaces. Same-target binding and actual VPS acceptance remain open. CI pending.

## C4a closeout

PR #4 merged at d51ec6bb5ca14f0f64bfb93416aa51381cd6b092 after eight green push/PR workflows. Composite acceptance remains explicitly not same-target proof.

## C4b private identity slice candidate

Two separately provisioned disposable containers on distinct internal networks, with distinct SSH host keys and immutable container IDs. The trusted fixture manager prepares descriptors before collecting facts. Real strict-key SSH reads a fixture-owned immutable identity marker, Docker inspect reads actual container identity/network address, and a real Nmap client observes SSH on the matching private IP. An independent-in-time loopback registry of provisioned mappings stands in for the cloud provider. Each scenario is evaluated by Cinc using independent inventory; actual other-target evidence is substituted one layer at a time, plus missing, stale, wrong-run, actual wrong-host-key rejection, wrong scope and mixed cases. No credentials or raw artifacts are published. This only proves private container identity binding against the fixture manager's records, not real provider-to-host attestation, Docker workloads on a VPS, public IPv4/IPv6, or identity-bound production reports. No cloud apply or paid resource. CI pending.

Follow-up review makes descriptor validity strictly boolean and adds eight deterministic unit tests for type/shape, matching layers, partial observations, contradiction precedence, wrong run, expiry and invalid time. The container acceptance remains pending.

[Run 49427965726](https://github.com/sergii/vps-security-baseline/actions/runs/49427965726) passed 8 identity contract unit tests and 11 native identity cases with actual SSH wrong-key rejection and independent cleanup.

## C4b native-report binding candidate

Run a narrow native Cinc host profile over the actual authenticated SSH connection to both private targets, including an in-report instance marker gate and a deliberately differing SSH config mode. The trusted fixture executor seals native report bytes, stage, exit and independently collected SSH identity. The finalizer blocks all findings of an unbound report, including apparent FAILs; preserves genuine independently bound findings if the separate exit file is missing, but still reports execution ERROR. Eleven cases verify matching healthy/violation, swapped report, swapped report plus receipt, absent/stale/wrong-run receipt, modified bytes, mismatched/missing exit and actual wrong expected instance inside the native report. Receipts are not signatures and assume a trusted private executor; no malicious-runner defense or live VPS readiness. This binds the narrow host native profile only, not the earlier composite Docker/provider/network reports. CI pending.

## C4b all-stage private binding candidate

[Run 49428551606](https://github.com/sergii/vps-security-baseline/actions/runs/49428551606) passed all 22 identity/SSH-report scenarios, 8 unit tests and five push workflows. The next private slice uses the same trusted descriptor for all four native stages, with layer-specific receipts; a stage cannot use another layer's identity. Actual Docker no-published-ports configuration and actual private Nmap SSH/extra-port observations, plus a simulated provider guard flag, are projected with identity from the same collection operation. Two targets produce deliberately different host, provider and private network results; no public listeners or real cloud services. Ten composite cases cover valid healthy/violating reports, cross-target bundle swaps in each added layer, missing receipt, wrong identity layer, mixed errors/missing/failures, wrong run and missing stage. This is narrow all-stage binding acceptance, not the full 35-control policy suite bound to one real VPS. The trusted executor is still the trust boundary; no signed attestation or real public scan. CI pending.

## C4b.3 offline live-lab preflight candidate

The preceding all-stage private binding suite passed 32 scenarios at [49430081660](https://github.com/sergii/vps-security-baseline/actions/runs/49430081660). For the next slice, a pure Ruby preflight accepts only the existing private pair design (two servers, two networks, two subnets and two guards, cx23/hel1, explicit numeric image and project IDs, no public IPs, probes or backups). It compares an independently supplied approved request, bounds the lease to two hours, requires a recent approval and current lease, a non-expired operator-supplied quote and an estimated cost within the approved integer EUR-micros cap. This is a contract test, not a real price quote, authenticated approval, billing limit or apply permission. No CLI or API write path.

Cleanup planning accepts only a fresh complete project inventory and a trusted run-owned ledger of exact resource IDs, compares names and ownership/lease labels, blocks suspicious resources and duplicates, orders servers before firewalls and networks, and distinguishes an empty confirmed inventory from a cleanup candidate. A TTL-only selection cannot plan cleanup before expiry. Actual pagination/completeness, ledger persistence, project authentication, provider delete/read-after-delete and independent scheduled janitor remain unimplemented. No public probe is authorized by this gate. Next: separately reviewed live root, private management route and public probe guard, trusted operator approval, real pricing, then explicitly authorized apply. No credentials or paid resources. CI pending.

## C4b.2 + C4b.3 closeout

PR #7 merged at 75ed99cc278dd27b095612bc7986228b843f7230 after all ten push/PR workflows passed. Cumulative acceptance includes 32 binding scenarios, 8 identity unit tests, 18 preflight tests, 7 mocked plans and verified private fixture cleanup.

## C4b.4 read-only provider inventory candidate

Read the unfiltered server, firewall and network lists using the [Hetzner Cloud API](https://docs.hetzner.cloud/reference/cloud) pagination contract. The adapter requires independent trusted project-to-token binding, fixed HTTPS peer verification (loopback only for tests), no proxy or redirects, bounded body/page/time limits, strict JSON, consistent known totals and exact page sequence, no duplicate IDs within a resource type, and allowlisted labels. Unknown total, authorization failure, rate limit and partial lists cannot produce a cleanup-compatible inventory. The result's completeness is limited to the three lab-owned resource types, not every cloud product or an atomic provider snapshot. The project binding is a trusted operator input, not a provider-authenticated project ID; a real credential bootstrap remains required. Actual loopback HTTP tests exercise two-page results, zero resources, wrong project/token, incomplete/invalid pages and secret projection. No provider write method, live entrypoint, token, paid resource, or live API call. CI pending.

## C4b.4 durable ledger and cleanup executor candidate

[Run 49433188307](https://github.com/sergii/vps-security-baseline/actions/runs/49433188307) passed seven read-only inventory tests (30 assertions), mock plans and fixture cleanup. Add a private, locked, fsync-backed local resource ledger with a durable create intent before a request and exact provider ID confirmation after it. A lost create response leaves unresolved intent, blocks sealing and prevents automatic cleanup/zero claims; manual reconciliation and an independently durable host remain necessary. Sealed ledgers reject new provisioning, and cleanup holds the same cooperative lock. The cleanup executor is deliberately loopback-only with a synthetic token and fixed resource paths. It uses fresh complete read-only inventory and exact-ID ownership planning before each DELETE, verifies disappearance with another inventory, stops on unconfirmed deletion or provider error, and can reopen the ledger for expiry-only recovery. Tests cover partial creation, corrupt/symlink ledger, unknown resources, unrelated resources, response loss, unconfirmed deletion and idempotent rerun. No live DELETE transport, independent scheduler, authenticated project credentials, atomic provider snapshot, durable remote store or real cloud deployment. CI pending.

## C4b.4 independent TTL recovery candidate

PR #8 merged at 960759745a5d328bccd6eeb5918fbdf131d4b749 after four green workflows. The next slice adds a separate one-shot loopback janitor process, reopening the private journal using a separately persisted trusted request. An expired open journal is atomically fenced against further cooperating creates if no creation intent remains unresolved. Uncertain creation is not auto-adopted; it reports unresolved_intent and needs reconciliation. Lock contention returns busy instead of waiting indefinitely. The real subprocess tests terminate a producer with SIGKILL after ID confirmation and before confirmation, verify exact cleanup or explicit refusal, test concurrent locking and malformed trust input, and confirm idempotent recovery. This is same-host process independence, not survival of a lost host or an independently deployed scheduled service. No live provider deletion, schedule installation or cloud apply. CI pending.
