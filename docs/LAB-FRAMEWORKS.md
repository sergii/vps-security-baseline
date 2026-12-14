# Lab lifecycle framework research

Status: both lifecycle spikes passed; proposed decision in ADR-005. Date: 2026-12-14.

## Baseline and non-negotiable contracts

Cinc Auditor 7.3.4 in the existing immutable image is the sole compliance engine. The Bash/Docker baseline passed the complete Phase A/B CI. Do not migrate the audit implementation into a lab orchestrator. The laboratory may manage only disposable targets, configuration deltas, invocations of the existing verifier, and cleanup. Preserve exact native reports and exit codes, pinned profiles, verified SSH host keys and independent expected outcomes. A negative policy result is an expected test result only if its exact controls/assertions match. No public ports or cloud secrets in research CI.

## Source-based comparison (2026-12-14)

| Criterion | Existing Bash/Docker | Docker Compose | Molecule | Test Kitchen |
|---|---|---|---|---|
| Lifecycle | Proven scripts | Declarative containers/network, external checks | Ansible-native create/converge/verify/destroy sequences | Driver/provisioner/verifier plugins |
| Configuration | Dockerfile and explicit mutation | Dockerfile/commands | Native Ansible playbooks and roles | Shell or Ansible plugin; Chef/Cinc provisioning also possible |
| Idempotence | Manual | Not a first-class configuration check | Built-in idempotence action | Explicit additional convergence check needed |
| Real VMs | External provisioning needed | Not a VPS provisioner | External OpenTofu/playbooks possible | Driver or external integration; Hetzner support not established |
| Pinned Cinc | Proven | External invocation | External verifier playbook can call existing harness | Dedicated Cinc verifier exists; embedded-gem runtime is not yet equivalent to the pinned image |
| Evidence and codes | Proven | External invocation | Verify with the existing harness | Must demonstrate exact native codes and reporter behavior |
| Maintenance | Low dependency count, custom lifecycle | Extra Compose CLI, less shell for containers | Python/Ansible dependencies, fewer custom lifecycle concepts | Ruby/plugin ecosystem; driver and verifier compatibility risks |

Source notes:
- Molecule 26.12.0 was published Dec 2, 2026 ([PyPI](https://pypi.org/project/molecule/), [release](https://github.com/ansible/molecule/releases/tag/v26.12.0)). MIT per upstream repository. Native inventory and playbooks are documented in [Ansible-native configuration](https://docs.ansible.com/projects/molecule/ansible-native/) and [workflow reference](https://docs.ansible.com/projects/molecule/workflow/). This avoids adopting a special Docker driver solely to run a simple lab.
- Test Kitchen GitHub latest release is v4.3.0 (Dec 3, 2026); the RubyGems listing retrieved for this research showed 4.2.1 (Nov 26). Verify package availability before choosing the runtime. Apache-2.0. [Releases](https://github.com/test-kitchen/test-kitchen/releases), [RubyGems](https://rubygems.org/gems/test-kitchen).
- [kitchen-cinc-auditor documentation](https://kitchen.ci/docs/verifiers/cinc-auditor/) confirms a dedicated verifier, Ruby >=3.1, Cinc gem source and reporter options. [Latest release](https://github.com/test-kitchen/kitchen-cinc-auditor/releases) returned 0.2.1 (Aug 23, 2026). This is promising but loads Cinc through Ruby gems, rather than automatically guaranteeing our exact OCI runtime.
- [kitchen-docker](https://github.com/test-kitchen/kitchen-docker) has a maintainer-wanted/known-issues notice despite a recent 3.4.1 release (Aug 30, 2026, [RubyGems](https://rubygems.org/gems/kitchen-docker)). This is a lifecycle risk, not proof that the driver fails. [kitchen-ansible](https://rubygems.org/gems/kitchen-ansible) lists 0.58.0 (Mar 3, 2026); verify its source location and compatibility before adoption. [Ecosystem](https://github.com/test-kitchen/test-kitchen/blob/main/ECOSYSTEM.md) documents the plugin choices.

## Practical experiment 1: Molecule

An isolated Ansible-native scenario creates the same Ubuntu/OpenSSH image and internal network as the existing Bash lab, converges the SSH permissions, tests idempotence, then invokes the actual existing Cinc SSH mutation suite against that target. It checks the exact DevSec control outcomes and wrong host key rejection. The existing verifier is unchanged. The playbooks and an outer emergency cleanup are scoped to a unique fixture name. The experiment records dependency versions and elapsed wall time, and checks that the target, network and image were removed. No paid resources. Top-level packages are pinned for research; transitive resolution is recorded, not yet locked.

Run `bash scripts/research-molecule.sh` on a Linux Docker host with Python >=3.12, Git, OpenSSH tools and network access to the public registries. This is an experimental entrypoint, not the production audit interface. CI result pending.

## Practical experiment 2: Test Kitchen

Pending. First resolve a compatible isolated bundle of Test Kitchen, its Cinc verifier and the exact Cinc 7.3.4 dependency. Inspect how the verifier maps native exit codes, host-key trust and reporter JSON. If it cannot retain our exact pinned runtime, use its lifecycle only and invoke the same external Cinc harness, or reject the native verifier path. Compare actual Docker lifecycle and cleanup, not only installation. Do not add Chef/Cinc Client as a second configuration system solely for this experiment.

## Decision gate before Phase C

Compare actual success, timings, idempotence and cleanup against the Bash baseline. Compose remains a simple fallback, especially for container-only lifecycle. Molecule is the leading hypothesis if reusable Ansible roles become central, not an adopted dependency. Keep OpenTofu/cloud-init as the planned real VPS provisioning boundary. Require a superseding ADR only if the architecture contract changes. No provider account, live server, cloud resource or billing authorization has been used.

## Molecule result and Test Kitchen source review (2026-12-14)

[Molecule run 49390956715](https://github.com/sergii/vps-security-baseline/actions/runs/49390956715) succeeded: create/converge/idempotence/verify/destroy, all five controls, exact SSH permission mutation and wrong host key rejection, and independent cleanup inspection. Main [regression run 49390956295](https://github.com/sergii/vps-security-baseline/actions/runs/49390956295) also passed (50 unit tests and 55 acceptance checks).

Two source-level blockers were found in the default Kitchen plugin path. The exact [kitchen-cinc-auditor 0.2.1 verifier](https://github.com/test-kitchen/kitchen-cinc-auditor/blob/kitchen-cinc-auditor/v0.2.1/lib/kitchen/verifier/cinc_auditor.rb) treats exit 101 as successful and loads the Ruby runtime in-process, not the pinned OCI image. This is not equivalent to our unknown-skip/waiver semantics. The [kitchen-docker 3.4.1 Linux create implementation](https://github.com/test-kitchen/kitchen-docker/blob/v3.4.1/lib/kitchen/docker/container/linux.rb) passes port 22 to run_container; the [CLI helper](https://github.com/test-kitchen/kitchen-docker/blob/v3.4.1/lib/kitchen/docker/helpers/cli_helper.rb) emits a published port whenever that argument is set, even with use_internal_docker_network. This is incompatible with the lab's no-published-ports requirement as reviewed. We do not run or patch that driver. No general claim is made about later releases.

The [Hetzner driver documentation](https://kitchen.ci/docs/drivers/hetzner/) confirms kitchen-hetzner exists, with public IPv4 and orphan detection limitations. The earlier comparison's unestablished Hetzner support is superseded by this finding, but its fit with our private administration, trusted SSH and TTL cleanup is not proven. Do not invoke the driver or create paid resources.

## Practical experiment 2: Test Kitchen external lifecycle

Use the built-in exec driver with documented local lifecycle hooks, shell provisioner and shell verifier. The pinned Test Kitchen Git revision 488e469a503aae15ec94ad674c50a24a4a5c7c22 (v4.3.0) is bundled into a private temporary workspace; the resolved lockfile is recorded. It creates/destroys the same isolated Ubuntu fixture through local hooks, converges the same mode with a shell command, explicitly tests idempotence, then invokes the existing Cinc acceptance harness. The original Docker lifecycle remains necessary in the hooks; this is an external lifecycle integration, not evidence that the native Docker or Cinc verifier plugins work. No Chef Client or second compliance engine. No published ports. Compare maintenance and cleanup as well as elapsed times. The outer cleanup is independent; only a successful Kitchen lifecycle with no remaining named resources can pass. The CI result is pending. Run bash scripts/research-kitchen.sh.

## Kitchen first CI attempt

[Run 49392396897](https://github.com/sergii/vps-security-baseline/actions/runs/49392396897) failed at `bundle: command not found` before dependency resolution or lifecycle execution. This is a runner bootstrap issue, not a verdict on Kitchen. [Molecule rerun 49392396688](https://github.com/sergii/vps-security-baseline/actions/runs/49392396688) passed again. The Kitchen research script now installs pinned Bundler 2.6.9 into the disposable GEM_HOME and records Ruby/Bundler versions. Re-run before making the final framework decision.

## Kitchen result and recommendation

[Run 49393169229](https://github.com/sergii/vps-security-baseline/actions/runs/49393169229) passed all five controls, exact two-assertion mutation, wrong key rejection, explicit idempotence and cleanup. Kitchen reported 35.84 seconds for the lifecycle; installation excluded. No controlled comparative performance benchmark has been performed. Choose Molecule/Ansible for reusable configuration roles, OpenTofu/cloud-init for provisioning/bootstrap and retain Bash/Docker for existing regression tests. Kitchen remains an external-lifecycle alternative; no native plugin adoption. See [ADR-005](adr/0005-laboratory-lifecycle.md).
