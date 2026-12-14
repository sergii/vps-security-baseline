# Phase A - engine acceptance

Status: harness prepared; real runtime execution not yet verified. Do not start Phase B based on synthetic unit tests alone.

## Run

```sh
make phase-a
```

The script uses the exact candidate Cinc OCI digest on linux/amd64, checks the actual major version, locates packaged Ruby, mounts fixture profiles read-only and writes separate native reports, logs and exit codes. Network is disabled for all synthetic runs. No cloud accounts or actual VPS targets are used. Verify the image trust and actual architecture before accepting the pin.

The fixtures cover passing, failing, unknown skip, assertion exception, active run:false waiver (observable marker must remain absent), active run:true waiver (marker must exist), expired waiver, native command/file/JSON/XML resources, and synthetic dependency-wrapper inclusion/exclusion. Native 100/101 mappings are observed and recorded, not presumed; the acceptance gate requires distinct codes for fail and skip, and an unexpected result blocks completion. The strict verifier is not the Phase B summarizer. Inspect real exception metadata and run:true waiver semantics before finalizing ADR-003 mapping. Unit tests exercise only the harness against synthetic native-shaped data.

## Remaining mandatory acceptance

- Run the Docker harness on a real Docker runner; inspect native reports, especially exception and waiver metadata, and correct fixtures against actual behavior where necessary. Do not relax fail-closed requirements to get a green build.
- Review and test pinned DevSec Linux and SSH wrapper controls (candidate commits recorded below); verify dependency locking, inclusion/exclusion, resource availability and supported resource packs. The wrapper and SSH transport smoke test are not implemented in this initial harness.
- Verify agentless SSH against an authorized isolated fixture using trusted known_hosts. No public VPS needed.
- Verify the future Phase B summarizer under the packaged Ruby; this harness currently tests packaged Ruby and its JSON library only.

Candidate DevSec revisions (GitHub metadata and source inspected; not executed):
- Linux 2.11.0: [a9e6ad61d819c248bc2400d7750b3e2632dd0db2](https://github.com/dev-sec/linux-baseline/commit/a9e6ad61d819c248bc2400d7750b3e2632dd0db2). Candidate selected `os-01` and `os-03` (file checks); inspect dependencies before inclusion.
- SSH 2.8.1: [975dff3caa1e6d912ae52be1f82318c9e42bedfa](https://github.com/dev-sec/ssh-baseline/commit/975dff3caa1e6d912ae52be1f82318c9e42bedfa). Candidate `sshd-04` and `sshd-05` (permissions); exclude static authentication controls that conflict with effective SSH semantics.

Phase A remains open until all acceptance criteria in ADR-001 pass. Phase C laboratory is documented in TESTING.md; it is intentionally not implemented here.

## Initial local execution record

- Ruby 3.3.8 (developer host): 11 verifier unit tests, 10 assertions, no failures or errors.
- Ruby and Bash syntax checks and YAML parsing passed.
- Actual `scripts/phase-a.sh` preflight exited 1 because Docker is unavailable; no native Cinc acceptance case ran. Registry access also unavailable in this environment.
- GitHub repository remained uninitialized; workflow prepared, not pushed or executed. No resources provisioned.
