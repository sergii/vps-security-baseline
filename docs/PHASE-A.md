# Phase A - engine acceptance

Status: Phase A runtime acceptance passed on 2026-12-14. Phase B begins; packaged execution of its future summarizer is a Phase B integration gate.

## Run

```sh
make phase-a
```

The script uses the exact candidate Cinc OCI digest on linux/amd64, checks the actual major version, locates packaged Ruby, mounts fixture profiles read-only and writes separate native reports, logs and exit codes. Network is disabled for all synthetic runs. No cloud accounts or actual VPS targets are used. Verify the image trust and actual architecture before accepting the pin.

The fixtures cover passing, failing, unknown skip, assertion exception, active run:false waiver (observable marker must remain absent), active run:true waiver (marker must exist), expired waiver, native command/file/JSON/XML resources, and synthetic dependency-wrapper inclusion/exclusion. Native 100/101 mappings are observed and recorded, not presumed; the acceptance gate requires distinct codes for fail and skip, and an unexpected result blocks completion. The strict verifier is not the Phase B summarizer. Inspect real exception metadata and run:true waiver semantics before finalizing ADR-003 mapping. Unit tests exercise only the harness against synthetic native-shaped data.

## Original acceptance checklist (historical)

- Run the Docker harness on a real Docker runner; inspect native reports, especially exception and waiver metadata, and correct fixtures against actual behavior where necessary. Do not relax fail-closed requirements to get a green build.
- Review and test pinned DevSec Linux and SSH wrapper controls (candidate commits recorded below); verify dependency locking, inclusion/exclusion, resource availability and supported resource packs. The wrapper and SSH transport smoke test are not implemented in this initial harness.
- Verify agentless SSH against an authorized isolated fixture using trusted known_hosts. No public VPS needed.
- Verify the future Phase B summarizer under the packaged Ruby; this harness currently tests packaged Ruby and its JSON library only.

Candidate DevSec revisions (GitHub metadata and source inspected; not executed):
- Linux 2.11.0: [a9e6ad61d819c248bc2400d7750b3e2632dd0db2](https://github.com/dev-sec/linux-baseline/commit/a9e6ad61d819c248bc2400d7750b3e2632dd0db2). Candidate selected `os-01` and `os-03` (file checks); inspect dependencies before inclusion.
- SSH 2.8.1: [975dff3caa1e6d912ae52be1f82318c9e42bedfa](https://github.com/dev-sec/ssh-baseline/commit/975dff3caa1e6d912ae52be1f82318c9e42bedfa). Candidate `sshd-04` and `sshd-05` (permissions); exclude static authentication controls that conflict with effective SSH semantics.

Phase A runtime gate closed by the final CI run documented below; production-specific resource packs and the Phase B summarizer remain subject to later acceptance. Phase C laboratory is documented in TESTING.md; it is intentionally not implemented here.

## Initial local execution record

- Ruby 3.3.8 (developer host): 11 verifier unit tests, 10 assertions, no failures or errors.
- Ruby and Bash syntax checks and YAML parsing passed.
- Actual `scripts/phase-a.sh` preflight exited 1 because Docker is unavailable; no native Cinc acceptance case ran. Registry access also unavailable in this environment.
- GitHub repository remained uninitialized; workflow prepared, not pushed or executed. No resources provisioned.


## First real CI findings (2026-12-14)

- [Run 49374134127](https://github.com/sergii/vps-security-baseline/actions/runs/49374134127): Cinc 7.3.4, Ruby 3.4.11; artifact mount denied writes. Fixed by matching container UID/GID to the artifact owner; no permission relaxation.
- [Run 49374529643](https://github.com/sergii/vps-security-baseline/actions/runs/49374529643): 9/10 harness acceptance checks passed; dependency-wrapper verifier failed because the reporter repeats inherited metadata with an empty results array. Actual dependency control passed and excluded control was absent.
- Native observations: pass=0; fail=100; unknown skip=101; assertion exception=100 (explicit exception field); run:false waiver=101 (marker absent, skipped_due_to_waiver=true); run:true waiver=100 (marker present, failed assertion, skipped_due_to_waiver=false); expired waiver=100; resources=0; wrapper=0.
- Packaged Ruby path: /opt/cinc-auditor/embedded/bin/ruby. Phase B must distinguish an exception from a normal failed assertion even though both return native 100, and distinguish inherited metadata-only records from executed instances.
- Wrapper verifier now requires exactly one executed dependency record in its named profile; it allows at most one empty metadata alias in the wrapper. Unexpected duplicate execution still fails. Re-run required. Real DevSec and SSH acceptance are still open.

## Isolated DevSec and SSH acceptance

Synthetic runtime acceptance passed in [run 49374891594](https://github.com/sergii/vps-security-baseline/actions/runs/49374891594). The next gate uses a disposable Ubuntu container with no published ports, an internal Docker network and temporary SSH keys. It downloads the exact reviewed DevSec commits and vendors local profile dependencies before read-only execution. The selected controls are os-01, os-03, sshd-04 and sshd-05, plus a remote user/marker/OS assertion. All selected controls must actually execute and pass, all others must remain unexecuted. A negative run with a deliberately wrong trusted host key must fail with a host-key-specific error. No real VPS, cloud credentials or secrets are used. Docker fixture base digest and dependency lock are recorded per run; fixture packages are not a reproducible production OS snapshot. Phase C still verifies real VM and provider behavior. Resource packs beyond the selected controls are not validated by this test.

Run separately with `make phase-a-remote`. Pending actual CI result.

## Remote findings and first mutation (2026-12-14)

[Run 49376776358](https://github.com/sergii/vps-security-baseline/actions/runs/49376776358) successfully connected as the unprivileged audit account, executed the remote identity control and all four selected DevSec controls, and rejected the incorrect host key with native exit 1 and fingerprint mismatch. Linux os-01/os-03 and SSH sshd-04 passed. SSH sshd-05 correctly failed two assertions because the fixture used mode 0644 instead of the selected policy's 0600. This is a fixture configuration error, not an engine compatibility failure. The wrapper returned native 100. The hardened fixture now uses mode 0600; a separate mutation run changes only that file to 0644 and requires exactly the two observed assertion failures in sshd-05, with identical control/assertion coverage and no skips or execution errors. The file is restored before the negative host-key test. All actions are inside the disposable isolated target. The expanded suite remains pending a clean CI run.

## Phase A closeout

[Full green run 49381173963](https://github.com/sergii/vps-security-baseline/actions/runs/49381173963) at commit c5e67abf2ead854e6e317dcd846756a34db3b0b6: 14 unit tests, 10 synthetic acceptance checks and 7 remote acceptance checks passed. Cinc 7.3.4, embedded Ruby 3.4.11. All five remote controls passed (four selected DevSec controls and remote identity). Exact mutation: native exit 100, only sshd-05 failed with two expected assertions; coverage unchanged. Wrong host key: native exit 1 with fingerprint mismatch. Dependency lock generated and read-only profile execution succeeded. No paid VPS. This confirms the selected resources, not all DevSec controls, VM/kernel/firewall behavior or every privilege model. Carry the native report contract into Phase B. Verify the production summarizer in the same runtime in Phase B, rather than claiming it was implemented in Phase A.
