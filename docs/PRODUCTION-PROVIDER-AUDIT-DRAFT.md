# Production provider audit - Batch 3 working scope

The experimental host CLI is integrated in phase-a following PR #16. It has synthetic IPv4 and literal IPv6 SSH acceptance; it is not a full VPS audit and has not been validated on a real VPS.

This batch starts by hardening the existing read-only Hetzner adapter. A malformed TTL or run identifier must not be echoed into evidence. Collector output is facts, never a security verdict.

Remaining acceptance gates:

- Validate the production evidence envelope independently of collection, with bounded strict JSON, explicit run identity, timestamps, freshness, completeness, and exact provider identity. Missing credentials or unavailable transport must not pass. Contradictions or malformed data are errors. Pending firewall attachments cannot establish completed policy coverage.
- Keep the operator-provisioned token/project association distinct from an API-authenticated project identity. Validate the expected server ID, IPv4 and IPv6 prefix against the read-only server response. Establish SSH-to-provider binding separately; a matching inventory value alone is not proof that two observations concern the same VPS.
- Add production Cinc controls for provider firewall coverage and selected policy. Evaluate the complete set of applied firewall rules, not just one firewall or its name. Unsupported or incomplete evidence fails closed. Retain the existing private-lab profiles and contract unchanged.
- Exercise synthetic valid, violating, pending, missing, stale, malformed and mismatched evidence on the pinned Cinc runtime; use no paid resources or actual API credentials in PR CI.
- Integrate provider, workload and independent public network stages only after their production contracts and acceptance are verified. Keep full audit disabled until authoritative coverage is available.

No change to ADR-006 or deferred inventory RFC #15. Real authorized Hetzner acceptance, cross-layer binding, default external network reachability and full audit are still outstanding.

## Provider evidence admission (implemented, integration pending)

`ProductionProviderEvidence.context` prepares the expected server ID, public IPv4 and IPv6 prefix, run ID, start time and bounded policy TTL independently from the collector. `classify` validates the strict JSON envelope, canonical identity, timestamp, scope, firewall attachment IDs/statuses and projected rule schema. `read` restricts the evidence file to a private, ordinary non-symlink file of at most 16 MiB. No raw exception or rejected data is returned. The verifier uses the shorter of collector and policy TTL (default policy ceiling 60 seconds, configurable between 1 and 300 in the internal API). No production clock tolerance is introduced.

- Valid: complete, fresh, current-run provider facts with matching identity and only applied attachments. An empty attachment list is a valid observation, not a passing firewall policy.
- Missing: absent evidence, unavailable collector, missing credentials, stale run or TTL, incomplete scope or a pending attachment. Pending attachments block admission of the provider snapshot as a whole.
- Error: invalid shape or bounds, unknown fields, duplicate JSON keys, malformed rules, future/invalid timestamp, contradictory identity or collector error. A contradiction is not downgraded to missing just because the run is stale.

Local regression commands (unprivileged Ruby 3.3.8): `ruby tests/unit/production_provider_evidence_test.rb` (18 tests, 59 assertions) and `ruby tests/unit/production_adapters_test.rb` (30 tests, 113 assertions). The actual adapter projection is exercised with a synthetic transport, not live Hetzner. This module has no public CLI entry point, issues no compliance verdict, and does not independently attest a project ID or the SSH-to-provider relationship. Next: Cinc provider-specific evidence gates and policy controls with pinned-runtime acceptance; no production/full-scope activation.
