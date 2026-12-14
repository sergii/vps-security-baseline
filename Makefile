.PHONY: phase-a test
phase-a:
	bash scripts/phase-a.sh

test:
	ruby tests/unit/phase_a_check_test.rb
