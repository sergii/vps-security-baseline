# frozen_string_literal: true
require_relative '../../../scripts/audit_run'
require_relative 'evidence_cases'

directory, scenario, revision, image, started, run_id = ARGV
allowed = %w[healthy host-fail evidence-missing host-unavailable evidence-unavailable malformed-report mixed host-only]
abort 'invalid fixture scenario' unless allowed.include?(scenario)
host_case = %w[host-fail evidence-unavailable mixed].include?(scenario) ? 'fail' : 'pass'
profile = "phase-a-#{host_case}"
stages = [{ name: 'host', inventory: [{ profile: profile, id: profile, layer: 'host',
  required: true, assertion_count: 1, assertion_labels: [[host_case == 'pass' ? '1 is expected to eq 1' : '1 is expected to eq 2']], severity: 'high' }] }]
stages << { name: 'evidence', inventory: EvidenceCases.inventory } unless scenario == 'host-only'
run = { id: run_id, mode: 'fixture', scope: scenario == 'host-only' ? 'host-only' : 'synthetic-full',
  scenario: scenario, target_identity: EvidenceCases.context.fetch('target_identity'),
  started_at: started, as_of: Date.today.iso8601, revision: revision, runtime_image: image,
  engine_version: '7.3.4', ruby_version: RUBY_VERSION }
summary = AuditRun.finalize(directory: directory, run: run, stages: stages)
AuditRun.write(directory, summary)
puts "Fixture audit #{scenario}: #{summary.fetch(:verdict)}"
exit summary.fetch(:exit_code)
