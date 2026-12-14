# frozen_string_literal: true
require 'json'
require 'fileutils'
require_relative '../../../scripts/summarize'

module EvidenceCases
  PROFILE = 'vps-evidence'
  module_function

  def ref(id)
    [PROFILE, id]
  end

  ASSERTION_LABELS = {
    'evidence-integrity' => [['integrity gate is valid']],
    'evidence-available' => [['availability gate is satisfied']],
    'network-listener-policy' => [['listener policy is satisfied']],
    'privilege-gate' => [['synthetic privilege observation is authorized']],
    'privileged-observation' => [['privileged observation is satisfied']],
    'feature-applicability' => [['feature applicability is applicable'], ['feature applicability is not applicable']],
    'feature-policy' => [['feature policy is satisfied']],
    'independent-host-policy' => [['independent policy is satisfied']]
  }.freeze

  def inventory
    %w[evidence-integrity evidence-available network-listener-policy privilege-gate privileged-observation
       feature-applicability feature-policy independent-host-policy].map do |id|
      spec = { profile: PROFILE, id: id, layer: id == 'independent-host-policy' ? 'host' : 'evidence',
               required: true, assertion_count: 1, assertion_labels: ASSERTION_LABELS.fetch(id) }
      case id
      when 'evidence-integrity', 'privilege-gate', 'feature-applicability'
        spec[:gate] = :integrity
      when 'evidence-available'
        spec[:gate] = :availability
        spec[:requires] = [ref('evidence-integrity')]
      when 'network-listener-policy'
        spec[:requires] = [ref('evidence-integrity'), ref('evidence-available')]
      when 'privileged-observation'
        spec[:requires] = [ref('privilege-gate')]
      when 'feature-policy'
        spec[:applicability] = { gate: ref('feature-applicability'),
          applicable: 'feature applicability is applicable',
          not_applicable: 'feature applicability is not applicable' }
      end
      spec
    end
  end

  def context
    { 'collector' => { 'name' => 'synthetic-network', 'version' => '1' },
      'run_id' => 'fixture-run', 'started_at' => '2026-12-14T12:00:00Z',
      'evaluated_at' => '2026-12-14T12:01:00Z', 'max_ttl_seconds' => 60,
      'target_identity' => { 'ssh_endpoint' => 'audit@10.0.0.5', 'ssh_host_key_fingerprint' => 'SHA256:fixture',
        'provider_server_id' => 123, 'public_ipv4' => '203.0.113.5', 'public_ipv6' => '2001:db8::5' },
      'identity_binding_verified' => true,
      'scope' => { 'family' => 'ipv6', 'target' => '2001:db8::5', 'vantage' => 'external-fixture',
        'protocol' => 'tcp', 'ports' => [443, 5432] },
      'privilege_ok' => true, 'feature_enabled' => true, 'independent_ok' => true }
  end

  def envelope(c)
    { 'schema_version' => 1, 'collector' => c['collector'], 'run_id' => c['run_id'],
      'target_identity' => c['target_identity'].dup, 'collected_at' => '2026-12-14T12:00:30Z',
      'ttl_seconds' => 60, 'status' => 'ok', 'scope' => c['scope'].merge('complete' => true),
      'data' => { 'listener_exposed' => false } }
  end

  CASES = {
    'valid' => [0, {}],
    'missing-file' => [3, { 'evidence-available' => 'MISSING_EVIDENCE', 'network-listener-policy' => 'MISSING_EVIDENCE' }],
    'missing-token' => [3, { 'evidence-available' => 'MISSING_EVIDENCE', 'network-listener-policy' => 'MISSING_EVIDENCE' }],
    'stale-run' => [3, { 'evidence-available' => 'MISSING_EVIDENCE', 'network-listener-policy' => 'MISSING_EVIDENCE' }],
    'stale-ttl' => [3, { 'evidence-available' => 'MISSING_EVIDENCE', 'network-listener-policy' => 'MISSING_EVIDENCE' }],
    'future' => [1, { 'evidence-integrity' => 'ERROR', 'evidence-available' => 'ERROR', 'network-listener-policy' => 'ERROR' }],
    'invalid-json' => [1, { 'evidence-integrity' => 'ERROR', 'evidence-available' => 'ERROR', 'network-listener-policy' => 'ERROR' }],
    'wrong-target' => [1, { 'evidence-integrity' => 'ERROR', 'evidence-available' => 'ERROR', 'network-listener-policy' => 'ERROR' }],
    'unverified-binding' => [3, { 'evidence-available' => 'MISSING_EVIDENCE', 'network-listener-policy' => 'MISSING_EVIDENCE' }],
    'incomplete-scope' => [3, { 'evidence-available' => 'MISSING_EVIDENCE', 'network-listener-policy' => 'MISSING_EVIDENCE' }],
    'ipv6-unavailable' => [3, { 'evidence-available' => 'MISSING_EVIDENCE', 'network-listener-policy' => 'MISSING_EVIDENCE' }],
    'collector-error' => [1, { 'evidence-integrity' => 'ERROR', 'evidence-available' => 'ERROR', 'network-listener-policy' => 'ERROR' }],
    'privilege-denied' => [1, { 'privilege-gate' => 'ERROR', 'privileged-observation' => 'ERROR' }],
    'not-applicable' => [0, { 'feature-policy' => 'NOT_APPLICABLE' }],
    'exposed' => [2, { 'network-listener-policy' => 'FAIL' }],
    'mixed-fail-missing' => [2, { 'evidence-available' => 'MISSING_EVIDENCE', 'network-listener-policy' => 'MISSING_EVIDENCE', 'independent-host-policy' => 'FAIL' }],
    'mixed-fail-missing-error' => [1, { 'evidence-available' => 'MISSING_EVIDENCE', 'network-listener-policy' => 'MISSING_EVIDENCE', 'independent-host-policy' => 'FAIL', 'privilege-gate' => 'ERROR', 'privileged-observation' => 'ERROR' }]
  }.freeze

  def generate(dir)
    CASES.each_key do |name|
      c = context
      e = envelope(c)
      case name
      when 'missing-token' then e['status'] = 'missing_credentials'
      when 'stale-run' then e['run_id'] = 'previous-run'
      when 'stale-ttl' then e['ttl_seconds'] = 5
      when 'future' then e['collected_at'] = '2026-12-14T12:01:01Z'
      when 'wrong-target' then e['target_identity']['provider_server_id'] = 456
      when 'unverified-binding' then c['identity_binding_verified'] = false
      when 'incomplete-scope' then e['scope']['ports'] = [443]
      when 'ipv6-unavailable' then e['status'] = 'env_unavailable'
      when 'collector-error' then e['status'] = 'error'
      when 'privilege-denied' then c['privilege_ok'] = false
      when 'not-applicable' then c['feature_enabled'] = false
      when 'exposed' then e['data']['listener_exposed'] = true
      when 'mixed-fail-missing', 'mixed-fail-missing-error'
        e['status'] = 'missing_credentials'
        c['independent_ok'] = false
        c['privilege_ok'] = false if name.end_with?('error')
      end
      path = File.join(dir, name)
      FileUtils.mkdir_p(path, mode: 0o700)
      File.write(File.join(path, 'context.json'), JSON.generate(c))
      next if name == 'missing-file'
      File.write(File.join(path, 'evidence.json'), name == 'invalid-json' ? '{broken' : JSON.generate(e))
    end
  end

  def verify(dir)
    CASES.each do |name, (exit_code, differences)|
      report = JSON.parse(File.read(File.join(dir, "#{name}.json")))
      native = Integer(File.read(File.join(dir, "#{name}.exit")))
      findings = AuditSummary.normalize(report: report, expected: inventory, native_exit: native, as_of: Date.today)
      summary = AuditSummary.aggregate(findings, scope: 'synthetic-full')
      actual = findings.to_h { |f| [f[:id], f[:status]] }
      expected = inventory.to_h { |s| [s[:id], differences.fetch(s[:id], 'PASS')] }
      raise "#{name}: expected #{exit_code}/#{expected}, got #{summary[:exit_code]}/#{actual}" unless
        summary[:exit_code] == exit_code && actual == expected && findings.size == expected.size
      File.write(File.join(dir, "#{name}.summary.json"), JSON.pretty_generate(summary))
      puts "PASS #{name}: canonical exit #{exit_code}"
    end
  end
end

if $PROGRAM_NAME == __FILE__
  mode, dir = ARGV
  abort 'generate or verify required' unless %w[generate verify].include?(mode)
  EvidenceCases.public_send(mode, dir)
end
