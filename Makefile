.PHONY: phase-a test
phase-a:
	bash scripts/phase-a.sh

test:
	ruby tests/unit/phase_a_check_test.rb
	ruby tests/unit/summary_test.rb
	ruby tests/unit/evidence_contract_test.rb
	ruby tests/unit/audit_run_test.rb
	ruby tests/unit/fixture_projection_test.rb

.PHONY: phase-a-remote
phase-a-remote:
	bash scripts/phase-a-remote.sh

.PHONY: phase-b-evidence
phase-b-evidence:
	bash scripts/phase-b-evidence.sh

.PHONY: phase-b-audit
phase-b-audit:
	ruby tests/acceptance/phase-b/audit_cases.rb

.PHONY: phase-b-secrets
phase-b-secrets:
	bash scripts/phase-b-secrets.sh
