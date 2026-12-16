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
