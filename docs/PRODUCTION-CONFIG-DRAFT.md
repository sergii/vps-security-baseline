# Production configuration and execution plan (draft)

Batch 2 is a local development foundation, not a live auditor. ADR-006 remains the public CLI contract. The CLI still refuses live execution. The Ruby modules are internal and intended for the pinned Cinc runtime, not a new host Ruby dependency. No real cloud or SSH requests have been executed by this batch.

## Inventory v1

Operator-owned inventory and policies are trusted configuration, not collector evidence. Use private files, separately provision the trusted SSH known_hosts, and keep credentials outside these files. The validator accepts Hetzner, explicitly named non-root SSH accounts, an independently established fingerprint, numeric project and server IDs, IPv4, and IPv6 address plus assigned network prefix (or explicit null for both). Null does not establish IPv6 non-applicability. Example values below are documentation-only placeholders.

```yaml
schema_version: 1
targets:
  production:
    provider: hetzner
    ssh:
      host: audit.example.invalid
      user: audit
      port: 22
      host_key_fingerprint: 'SHA256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    cloud:
      project_id: 7
      server_id: 42
      public_ipv4: 192.0.2.42
      public_ipv6: '2001:db8::42'
      public_ipv6_prefix: '2001:db8::/64'
    policy: production
```

## Policy v1

```yaml
schema_version: 1
policies:
  production:
    allowed_public_tcp_ports: [443]
    ssh_contexts:
      - {user: audit, host: probe.example.invalid, addr: '192.0.2.10', laddr: '192.0.2.42', lport: 22}
      - {user: root, host: probe.example.invalid, addr: '192.0.2.10', laddr: '192.0.2.42', lport: 22}
```

Use real, reviewed effective SSH Match contexts. Requiring root and audit contexts is a minimum validation rule, not a proof of coverage. This draft supports no waivers and rejects unknown keys, duplicate mappings, YAML aliases, explicit tags, multiple documents, symlinks and oversized files. It does not yet carry authoritative full-stage expected control coverage, TTL or waiver references. Do not use these examples as final configuration contracts until reviewed.

## Execution preparation

`ProductionConfig.load(inventory_path:, policy_path:)` returns validated configuration. `ProductionPlan.build(config:, target_id:, scope:)` returns an ordered stage list with `execution_available: false` and `full_compliance: false`. It performs no network calls and excludes addresses and fingerprints from the plan. Host scope has one stage; full scope has host, Docker, provider, network. These are logical stages, not assertions of coverage. `ProductionPlan.host_inputs` selects the production observation mode explicitly and supplies the selected policy's SSH contexts.

`ProductionSSH.prepare(ssh:, known_hosts_path:)` accepts exactly one operator-pinned public key for the endpoint (including non-default port), matches the SHA256 fingerprint to the SSH wire key blob, rejects wildcards, markers, aliases and symlinks, and prepares a strict Cinc credentials/config candidate. It never authenticates or reads the private key. The candidate must be independently validated with the actual pinned Cinc/Net::SSH runtime, including non-default port and IPv6. Host-key trust alone does not prove cross-layer server identity. No automatic key discovery or trust-on-first-use.

## Production host observations

The existing Cinc host profile keeps the fixture default for backwards compatibility. Production input must explicitly select `observation_mode: production`. The same control DSL and IDs remain unchanged; production mode uses fixed, read-only observation commands rather than `/usr/local/sbin/lab-read`:

- Firewall: `/usr/bin/sudo -n /usr/sbin/nft -j list ruleset`.
- PostgreSQL: `/usr/bin/sudo -n -u postgres /usr/bin/psql -X -w -At -h /var/run/postgresql -p 5432 -d postgres -c 'SHOW listen_addresses'`.
- Redis: `/usr/bin/redis-cli -h 127.0.0.1 -p 6379 --raw CONFIG GET bind`.

Use only exact, separately reviewed sudo command grants, not broad psql, nft, or arbitrary shell access. These commands target the documented standard local Ubuntu endpoints; custom ports, multiple PostgreSQL clusters, Unix-only or authenticated Redis, missing packages/services and inaccessible observations are not automatically covered. No credentials are provisioned by the auditor. Failed observations are integrity errors, not a pass or N/A. Cinc integration, actual host privileges, effective command paths, service-specific applicability and absence detection require acceptance. The existing firewall control covers default-chain policy only, not rule reachability or published Docker ports.

## Provider adapter

`ProductionProviders.resolve('hetzner')` returns a read-only collector. `collect(target:, run_id:, token:, trusted_binding:, ttl_seconds:)` validates an operator-provisioned project/token hash binding outside inventory and uses the existing bounded strict JSON GET transport to the fixed Hetzner HTTPS API. The project binding is not proof that the API authenticates a numeric project ID. It checks server ID, assigned IPv4 and IPv6 prefix, projects firewall attachment IDs/status and rule direction, protocol, ports and IP ranges; unrecognized response shapes fail closed. Names, descriptions, tokens and raw API responses are not returned. A technically `ok` collection is not a policy verdict, even for an empty firewall list or a pending attachment. Cinc provider controls must still evaluate the projected facts and independently bind the host and network stages.

## Gates before live CLI activation

- Validate the pinned Cinc transport and production host observations against real isolated Ubuntu fixtures, including wrong host key, wrong port, permission denial, missing service and non-mutation. Review exact sudo policy; no installation on audited hosts.
- Establish production same-target identity binding and stage receipts. The fixture `/etc/lab-instance-id` and private-lab receipt schema are not production identity.
- Promote authoritative expected control coverage and connect the provider projection to Cinc policy controls; validate actual API response shapes with sanitized fixtures. Add independent authorized IPv4/IPv6 network and Docker evidence.
- Execute independent stages, retain native reports and exits, and finalize with `AuditRun` / `AuditSummary`; avoid a second verdict engine. Keep the full-compliance gate closed until real acceptance.
- Verify packaged Ruby/Psych compatibility, actual Cinc execution, secret canaries, Linux/macOS and whole-repository regression. Do not run against a paid VPS without authorization.

Local developer verification: `ruby -Itest -e 'Dir["tests/unit/production*_test.rb"].sort.each { |f| require_relative f }'`. The observation tests use a stub of the Cinc resource/command interface, and provider tests inject a synthetic GET transport; no Docker, SSH or cloud access is required. They do not establish live readiness.

## Offline runner integration (Batch 2 continuation)

`ProductionHostInventory.specs` is the shared expected inventory for the existing 16 host controls. Phase C host acceptance uses the same independently maintained inventory; no expected control list is inferred from a report. The Docker fixture inventory remains separate. Provider and network production policy coverage is not implemented.

`ProductionRunner.run(config:, target_id:, scope:, artifacts_root:, fixture_executor:, mode: 'offline-fixture')` is an internal integration seam, not a public CLI command. It explicitly refuses every other mode. It creates a fresh private run directory under a trusted, owner-only artifact root, preserves bounded synthetic native reports and exits under `raw/host/`, and accepts a report for normalization only if its synthetic receipt matches the run ID, target ID, stage, fixture mode, digest and native exit. The receipt is not a live identity check and is not a production attestation. The executor is a trusted in-process fixture callback, not an external executable or user-supplied command.

The existing `AuditRun.finalize` and `AuditRun.write` generate the summary and exit code. No second verdict engine is introduced. The summary scope is `fixture-host` or `fixture-full`, and full compliance remains false. A full plan records the three unimplemented stages as execution errors rather than inventing policy controls or treating absent stages as N/A. Host findings remain visible when other stages are unavailable. Invalid or unbound reports cannot establish a violation or a pass; retained raw files must stay private. The callback contract currently exercises synthetic host reports only, not actual Cinc SSH execution or independent live stage transports.

Remaining blockers: independently establish same-target production binding, validate Cinc SSH configuration and read-only privileges, implement Docker/provider/network production policy coverage and actual stage adapters, and run pinned-runtime integration acceptance before exposing live `baselinectl audit TARGET --scope host|full`.
