# frozen_string_literal: true
require 'minitest/autorun'
require_relative '../../scripts/production_provider_report_binding'

class ProductionProviderReportBindingTest < Minitest::Test
  B = ProductionProviderReportBinding
  M = ProductionMetadataContext
  H = ProductionHostBinding
  I = ProductionProviderInventory

  def setup
    @now = Time.utc(2026, 12, 16, 7, 0, 30)
    @started_at = (@now - 30).iso8601
    @target = { 'provider' => 'hetzner', 'policy' => 'strict', 'ssh' => { 'host' => 'private.example.invalid', 'port' => 2222,
      'user' => 'audit', 'host_key_fingerprint' => 'SHA256:' + 'a' * 43 },
      'cloud' => { 'server_id' => 42, 'project_id' => 7, 'public_ipv4' => '192.0.2.42',
        'public_ipv6' => '2001:db8::42', 'public_ipv6_prefix' => '2001:db8::/64' } }
    @config = { 'targets' => { 'web' => @target }, 'policies' => { 'strict' => { 'allowed_public_tcp_ports' => [443] } } }
    @descriptor = H.descriptor(config: @config, target_id: 'web', run_id: '1' * 24)
    @metadata = M.build(descriptor: @descriptor, target: @target)
    @host_specs = ProductionHostInventory.specs + [H.spec(@descriptor)]
    @host = report(@host_specs)
    @meta = report(M.specs(@metadata))
    @host_execution = { state: 'exited', cleanup_confirmed: true, native_exit: 0 }
    @metadata_execution = @host_execution.dup
    @provider = { 'schema_version' => 1, 'collector' => ProductionProviderEvidence::COLLECTOR,
      'run_id' => @descriptor.fetch('run_id'), 'collected_at' => (@now - 10).iso8601,
      'ttl_seconds' => 60, 'status' => 'ok',
      'target_identity' => { 'provider_server_id' => 42, 'public_ipv4' => '192.0.2.42', 'public_ipv6_prefix' => '2001:db8::/64' },
      'scope' => { 'complete' => true, 'resource' => 'server-firewalls' }, 'data' => { 'firewalls' => [] } }
  end

  def report(specs)
    { 'profiles' => [{ 'name' => specs.first.fetch(:profile), 'controls' => specs.map do |s|
      { 'id' => s.fetch(:id), 'results' => [{ 'status' => 'passed', 'code_desc' => s.fetch(:assertion_labels).first.first }] }
    end }] }
  end

  def controls(report) = report.fetch('profiles').first.fetch('controls')

  def arguments
    { config: @config, target_id: 'web', descriptor: @descriptor, started_at: @started_at,
      host_report: JSON.generate(@host), host_execution: @host_execution, metadata_report: JSON.generate(@meta),
      metadata_execution: @metadata_execution, provider_evidence: JSON.generate(@provider), now: @now }
  end

  def prepared
    B.prepare(**arguments.slice(:config, :target_id, :descriptor, :started_at, :provider_evidence))
  end

  def provider_report
    report(I.specs(binding_challenge: prepared.fetch(:challenge)))
  end

  def classify(native_report: provider_report, native_exit: 0, **overrides)
    B.classify(**arguments.merge(provider_report: JSON.generate(native_report),
      provider_execution: { state: 'exited', cleanup_confirmed: true, native_exit: native_exit }).merge(overrides))
  end

  def test_exact_native_report_admission
    native = provider_report
    state, receipt = classify(native_report: native)
    assert_equal :valid, state
    assert_equal prepared.fetch(:challenge), receipt.fetch('provider_input_challenge')
    assert_equal Digest::SHA256.hexdigest(JSON.generate(native)), receipt.fetch('provider_report_sha256')
    assert_equal Digest::SHA256.hexdigest(prepared.fetch(:inputs).fetch('policy')), receipt.fetch('provider_policy_sha256')
    assert_equal 0, receipt.fetch('provider_native_exit')
    refute receipt.key?('verdict')
  end

  def test_native_policy_failure_is_admissible
    native = provider_report
    controls(native).find { |c| c['id'] == 'provider-firewall-attached' }['results'].first['status'] = 'failed'
    state, receipt = classify(native_report: native, native_exit: 100)
    assert_equal :valid, state
    assert_equal 100, receipt.fetch('provider_native_exit')
  end

  def test_changed_policy_and_evidence_bytes_reject_report
    native = provider_report
    @config['policies']['strict']['allowed_public_tcp_ports'] = [80]
    assert_equal [:error, {}], classify(native_report: native)
    @config['policies']['strict']['allowed_public_tcp_ports'] = [443]
    assert_equal [:error, {}], classify(native_report: native, provider_evidence: arguments.fetch(:provider_evidence) + "\n")
  end

  def test_wrong_binding_label_and_missing_control
    native = provider_report
    controls(native).first['results'].first['code_desc'] = 'provider input binding observed ' + '0' * 64
    assert_equal [:error, {}], classify(native_report: native)
    controls(native).shift
    assert_equal [:error, {}], classify(native_report: native)
  end

  def test_execution_boundary
    native = provider_report
    assert_equal [:error, {}], classify(native_report: native, native_exit: 100)
    assert_equal [:error, {}], classify(native_report: native, provider_execution: { state: 'exited', cleanup_confirmed: false, native_exit: 0 })
  end

  def test_missing_or_unbound_provider_evidence_never_admitted
    native = provider_report
    assert_equal [:missing, {}], classify(native_report: native, provider_evidence: nil)
    @provider['target_identity']['provider_server_id'] = 43
    assert_equal [:error, {}], classify(native_report: native)
  end

  def test_invalid_policy_rejected
    @config['policies']['strict']['allowed_public_tcp_ports'] = [443, 443]
    assert_raises(ArgumentError) { prepared }
  end
end
