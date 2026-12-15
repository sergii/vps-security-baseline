# Live acceptance: operator handoff

Status: **blocked for real deployment**. The private container laboratory and mocked
OpenTofu plan are not evidence that the real VPS deployment is safe or ready.

## Exit conditions before the first real cloud write

- Dedicated disposable Hetzner project; independently verified project identity,
  separate least-privilege inventory and provisioning credentials, never in Git.
- Explicit operator authorization for maximum resource count, elapsed TTL and
  total EUR spend, including any management infrastructure. Revalidate an actual
  provider quote immediately before creation. An estimate is not a billing cap.
- Verify image ID, server type and location availability in that project.
- Establish a trusted private administration path to both separate private
  networks. The current private-only HCL has no public management path and no
  verified route from a GitHub-hosted runner. Do not remove the guard to gain
  access. If additional resources are necessary, amend the resource/budget
  contract and review isolation before approval.
- Establish independently authenticated SSH host-key bootstrap. Never TOFU.
- Provide a durable ledger outside the provisioning runner and a separately
  deployed, monitored TTL scheduler; prove recovery after runner/host loss.
  Current same-host janitor is loopback-only and cannot delete real resources.
- Review and test the actual live root and real provider write/cleanup transport.
  Current offline root uses dummy credentials and unreachable loopback endpoints.
  Do not replace these in CI or enable an apply workflow.
- Integrate the full policy inventory with one live target descriptor for each
  VPS. The narrow private binding tests do not bind all 35 policy controls.
- Approve a separate controlled external IPv4/IPv6 probe design before public
  addressing. The existing private-only request deliberately disallows it.
  No publicly exposed weak SSH, databases, production data or other services.

## Execution sequence once gates are satisfied

1. Review signed/independently approved request, pricing, fresh project inventory,
   configuration and saved plan. Enforce exact topology and bootstrap.
2. Provision only the two authorized disposable targets. Persist create intent
   and exact provider IDs; stop on ambiguity. Maintain an independent guard.
3. Confirm readiness and trusted management route; verify immutable base and
   scoped state snapshots. Apply only reviewed lab-specific deltas.
4. Audit each target with independently authenticated identity, complete expected
   control inventory and exact outcome assertions. Verify non-mutation.
5. Destroy on success or failure; verify exact IDs disappear from independently
   refreshed provider inventory. Escalate unresolved intents and incomplete lists.
6. Verify independent janitor recovery; record safe reports, scope, revisions,
   limitations and billing evidence. No full compliance claim before real
   acceptance and authoritative inventory exist.

The current phase remains offline until the operator supplies the missing
authorization and environment. No credentials should be posted to chat.

## Fixture orchestration contract

Run `ruby tests/unit/lab_fixture_lifecycle_test.rb` to exercise the actual
local journal and loopback HTTP lifecycle. The dedicated simulated project
starts empty; create intent precedes each POST, confirmed IDs and fresh
inventory bind the next operation, networks and guards precede servers,
and expected synthetic audit outcomes are 0 and 2. Cleanup is attempted
on both successful and failed audits, with independent absence checks.
Ambiguous creation leaves a pending intent and requires reconciliation.
No production endpoint, credentials, actual cloud-init execution, live
pricing, dependency attachment verification against Hetzner or remote
janitor is supplied by this fixture protocol. The audit callback is synthetic,
and fixture success never sets full_compliance. Do not treat this as a
substitute for the exit conditions above.
