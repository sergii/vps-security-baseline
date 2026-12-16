# frozen_string_literal: true
require 'minitest/autorun'
require_relative '../../scripts/production_cross_layer_binding'

class ProductionCrossLayerBindingTest < Minitest::Test
  B = ProductionCrossLayerBinding
  M = ProductionMetadataContext
  H = ProductionHostBinding

  def setup
    @now = Time.utc(2026, 12, 16, 7, 0, 30)
    @started_at = (@now - 30).iso8601
    @target = { 'provider' => 'hetzner', 'ssh' => { 'host' => 'private.example.invalid', 'port' => 2222,
      'user' => 'audit', 'host_key_fingerprint' => 'SHA256:' + 'a' * 43 },
      'cloud' => { 'server_id' => 42, 'project_id' => 7, 'public_ipv4' => '192.0.2.42',
        'public_ipv6' => '2001:db8::42', 'public_ipv6_prefix' => '2001:db8::/64' } }
    @config = { 'targets' => { 'web' => @target } }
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

  def classify(**overrides)
    B.classify(**{ config: @config, target_id: 'web', descriptor: @descriptor, started_at: @started_at,
      host_report: JSON.generate(@host), host_execution: @host_execution, metadata_report: JSON.generate(@meta),
      metadata_execution: @metadata_execution, provider_evidence: JSON.generate(@provider), now: @now }.merge(overrides))
  end

  def test_matching_receipt_has_exact_digests_and_no_policy_verdict
    state, receipt = classify
    assert_equal :valid, state
    assert_equal @descriptor.fetch('run_id'), receipt['run_id']
    assert_equal 'web', receipt['target_id']
    assert_equal @metadata.fetch('challenge'), receipt['metadata_challenge']
    assert_equal @provider.fetch('target_identity'), receipt['target_identity']
    assert_equal Digest::SHA256.hexdigest(JSON.generate(@host)), receipt['host_report_sha256']
    assert_equal Digest::SHA256.hexdigest(JSON.generate(@meta)), receipt['metadata_report_sha256']
    assert_equal Digest::SHA256.hexdigest(JSON.generate(@provider)), receipt['provider_evidence_sha256']
    refute receipt.key?('verdict')
    refute receipt.key?('full_compliance')
  end

  def test_bound_host_policy_failure_does_not_invalidate_identity
    control = controls(@host).find { |c| c['id'] == 'ssh-password-policy' }
    control['results'].first['status'] = 'failed'
    @host_execution[:native_exit] = 100
    state, receipt = classify
    assert_equal :valid, state
    assert_equal 100, receipt['host_native_exit']
  end

  def test_provider_missing_and_stale
    assert_equal [:missing, {}], classify(provider_evidence: nil)
    @provider['run_id'] = 'old'
    assert_equal [:missing, {}], classify
    @provider['run_id'] = @descriptor['run_id']
    assert_equal [:missing, {}], classify(max_ttl_seconds: 5)
  end

  def test_metadata_unavailable_is_missing
    controls(@meta).last['results'].first['status'] = 'failed'
    @metadata_execution[:native_exit] = 100
    assert_equal [:missing, {}], classify
  end

  def test_metadata_mismatch_outranks_missing_provider
    controls(@meta)[1]['results'].first['status'] = 'failed'
    controls(@meta)[2]['results'] = [{ 'status' => 'skipped',
      'skip_message' => 'Skipped control due to only_if condition: GATE:metadata-integrity' }]
    @metadata_execution[:native_exit] = 100
    assert_equal [:error, {}], classify(provider_evidence: nil)
  end

  def test_provider_contradiction_outranks_metadata_unavailability
    controls(@meta).last['results'].first['status'] = 'failed'
    @metadata_execution[:native_exit] = 100
    @provider['target_identity']['provider_server_id'] = 43
    @provider['run_id'] = 'stale'
    assert_equal [:error, {}], classify
  end

  def test_replay_same_run_id_different_challenge
    fresh = H.descriptor(config: @config, target_id: 'web', run_id: @descriptor.fetch('run_id'))
    assert_equal [:error, {}], classify(descriptor: fresh)
    controls(@host).last['results'].first['code_desc'] = H.spec(fresh)[:assertion_labels].first.first
    assert_equal [:error, {}], classify(descriptor: fresh)
  end

  def test_wrong_inventory_identity_or_target
    @target['cloud']['server_id'] = 43
    assert_equal [:error, {}], classify
    assert_equal [:error, {}], classify(target_id: 'other')
  end

  def test_cleanup_and_exit_metadata
    [:host_execution, :metadata_execution].each do |key|
      [{ state: 'exited', cleanup_confirmed: false, native_exit: 0 },
       { state: 'timeout_or_signal', cleanup_confirmed: true, native_exit: nil },
       { state: 'exited', cleanup_confirmed: true, native_exit: 0.0 },
       { state: 'exited', cleanup_confirmed: true, native_exit: 100 }].each do |execution|
        assert_equal [:error, {}], classify(**{key => execution})
      end
    end
  end

  def test_exact_control_coverage_and_waivers
    controls(@meta) << controls(@meta).last.dup
    assert_equal [:error, {}], classify
    controls(@meta).pop
    controls(@host).shift
    assert_equal [:error, {}], classify
    @host = report(@host_specs)
    controls(@meta).last['waiver_data'] = { 'skipped_due_to_waiver' => true }
    assert_equal [:error, {}], classify
  end

  def test_malformed_and_missing_native_reports
    [nil, '{"profiles":[],"profiles":[]}', '{"profiles":[null]}', 'SECRET-CANARY'].each do |raw|
      assert_equal [:error, {}], classify(metadata_report: raw)
      assert_equal [:error, {}], classify(host_report: raw)
    end
  end

  def test_run_deadline_and_future_start
    @provider['collected_at'] = (@now + 280).iso8601
    assert_equal [:missing, {}], classify(now: @now + 280)
    assert_equal [:error, {}], classify(started_at: (@now + 1).iso8601)
  end
end
