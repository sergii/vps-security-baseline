# Public host audit runtime boundary - design note

ADR-006 remains unchanged. The existing internal Ruby coordinator invokes Docker from its local process. Running it inside the Cinc container with a mounted Docker socket would grant the auditor excessive authority. Requiring Ruby on the host would change the agreed runtime contract.

Candidate public packaging: retain Bash as the host-side execution/lifecycle boundary and use the pinned Cinc embedded Ruby for configuration validation, preparation of a bounded private run plan, and finalization. Bash executes only a narrowly validated Docker command contract, confirms ownership and cleanup, and returns native artifacts to the finalizer. Never eval a generated shell command; use structured arguments, exclusive private directories, bounded process execution, pinned image, and the existing run-specific report admission contract. No socket mount, network-enabled configuration parser, or second compliance engine. Host-only remains distinct from full provider/network compliance.

This is a design note, not an accepted new ADR or implemented CLI. Before public activation, test the packaging boundary on Linux/macOS and the supported SSH endpoints; retain fail-closed handling of unsupported cases. In particular, the new alternate-port fixture switches its actual SSH daemon to port 2222 after the original outage test, verifies port 22 is closed, and tests the valid and wrong-key cases without any real VPS. IPv6 remains a separate acceptance task.

## Internal Bash runtime candidate

`scripts/production-host-runtime.sh` connects planner, Cinc audit and finalizer without requiring host Ruby. It uses fixed Docker argument arrays, a private invocation directory, read-only input/key mounts, offline planner/finalizer containers, bounded Docker client calls, inspected container exit metadata, ownership labels and verified cleanup. The executable entry point selects only the default bridge; the fixture harness can source the internal function to select a verified isolated C2 network. Only a finalized summary path and canonical exit code are published; uncertain cleanup or missing summary fails closed. A local trusted Docker context is required. No public CLI activation, IPv6 transport guarantee, real VPS acceptance or full-scope claim is made here. The Bash contract suite is stubbed; actual integration and macOS contract results depend on GitHub Actions.

## Experimental public host command (PR candidate)

```bash
baselinectl audit web-01 --scope host \\
  --inventory inventory.yml --policy policy.yml \\
  --ssh-key ~/.ssh/audit --known-hosts ~/.ssh/baseline_known_hosts \\
  --artifacts ./artifacts
```

All options are mandatory. Use only explicitly authorized targets, a trusted local Docker context, an existing private artifact directory (0700), a dedicated audit key (0400 or 0600), independently verified host-key fingerprint and matching single-entry known_hosts file, and the digest-pinned image already present locally. No live operation is performed by init or doctor. No default target, auto-discovery, provider API calls or full audit. Host checks cover the current 16 controls plus SSH run binding, not full VPS compliance; missing/unsupported services or privileges fail closed. Actual source-specific SSH Match contexts must be supplied; the profile is not proof of every possible SSH context. The CLI writes the summary path on stdout when finalization completes, with canonical exit 0/1/2/3. A runtime failure may exit 1 without a summary. Keep raw reports private. Public CLI synthetic acceptance uses the actual dispatcher and runtime, with only the test Docker shim substituting a verified isolated network. No real VPS, default-bridge external reachability, IPv6 or macOS Docker transport acceptance is claimed. ADR-006 and deferred RFC #15 remain unchanged.
