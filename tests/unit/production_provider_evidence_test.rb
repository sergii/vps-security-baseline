# frozen_string_literal: true
require 'minitest/autorun'
require 'tmpdir'
require 'fileutils'
require_relative '../../scripts/production_provider_evidence'
require_relative '../../scripts/production_provider'

class ProductionProviderEvidenceTest < Minitest::Test
  E = ProductionProviderEvidence

  def setup
    @now = Time.utc(2026, 12, 16, 1, 0, 30)
    @target = { 'provider' => 'hetzner', 'cloud' => { 'server_id' => 42, 'project_id' => 7,
      'public_ipv4' => '192.0.2.42', 'public_ipv6' => '2001:db8::42', 'public_ipv6_prefix' => '2001:db8::/64' } }
    @context = E.context(target: @target, run_id: 'current', started_at: (@now - 30).iso8601, max_ttl_seconds: 20)
    @evidence = { 'schema_version' => 1, 'collector' => E::COLLECTOR.dup,
      'run_id' => 'current', 'collected_at' => (@now - 10).iso8601, 'ttl_seconds' => 60, 'status' => 'ok',
      'target_identity' => @context['target_identity'].dup, 'scope' => { 'complete' => true, 'resource' => 'server-firewalls' },
      'data' => { 'firewalls' => [{ 'id' => 10, 'status' => 'applied', 'rules' => [
        { 'direction' => 'in', 'protocol' => 'tcp', 'port' => '443', 'source_ips' => ['0.0.0.0/0', '::/0'] },
        { 'direction' => 'out', 'protocol' => 'udp', 'port' => '53', 'destination_ips' => ['192.0.2.0/24'] },
        { 'direction' => 'in', 'protocol' => 'icmp', 'port' => nil, 'source_ips' => ['::/0'] }
      ] }] } }
  end

  def classify(raw = JSON.generate(@evidence), context: @context, now: @now)
    E.classify(raw, context: context, now: now)
  end

  def assert_missing = assert_equal([:missing, {}], classify)
  def assert_error = assert_equal([:error, {}], classify)
  def firewall = @evidence['data']['firewalls'].first
  def rule = firewall['rules'].first

  def test_complete_facts_are_not_a_policy_verdict
    assert_equal [:valid, @evidence['data']], classify
    @evidence['data']['firewalls'] = []
    assert_equal [:valid, { 'firewalls' => [] }], classify
  end

  def test_missing_file_and_technical_unavailability
    assert_equal [:missing, {}], classify(nil)
    %w[missing_credentials env_unavailable].each do |status|
      @evidence.merge!('status' => status, 'target_identity' => {}, 'data' => {})
      @evidence['scope']['complete'] = false
      assert_missing
    end
  end

  def test_technical_error_even_with_invalid_ttl
    @evidence.merge!('status' => 'error', 'ttl_seconds' => nil)
    assert_error
  end

  def test_unavailable_cannot_contain_complete_facts
    @evidence['status'] = 'missing_credentials'
    assert_error
    @evidence['scope']['complete'] = false
    assert_error
  end

  def test_pending_and_incomplete_coverage
    firewall['status'] = 'pending'
    assert_missing
    firewall['status'] = 'applied'
    @evidence['scope']['complete'] = false
    assert_missing
  end

  def test_stale_run_and_collection_before_run
    @evidence['run_id'] = 'previous'
    assert_missing
    @evidence['run_id'] = 'current'
    @evidence['collected_at'] = (@now - 31).iso8601
    assert_missing
  end

  def test_policy_and_collector_ttl_both_bound_freshness
    assert_equal :valid, classify(now: @now + 10).first
    assert_equal [:missing, {}], classify(now: @now + 11)
    @evidence['ttl_seconds'] = 9
    assert_missing
  end

  def test_future_and_invalid_timestamps
    [(@now + 1).iso8601, '2026-02-30T01:00:00Z', '2026-12-16T01:00:60Z', '2026-12-16T01:00:00+00:00'].each do |time|
      @evidence['collected_at'] = time
      assert_error
    end
    assert_equal [:error, {}], classify(now: @now - 31)
  end

  def test_wrong_server_outranks_staleness
    @evidence['run_id'] = 'old'
    @evidence['target_identity']['provider_server_id'] = 43
    assert_error
  end

  def test_wrong_ipv4_and_prefix_and_numeric_type
    original = @evidence['target_identity'].dup
    { 'public_ipv4' => '192.0.2.43', 'public_ipv6_prefix' => '2001:db8::/48', 'provider_server_id' => 42.0 }.each do |k, v|
      @evidence['target_identity'] = original.merge(k => v)
      assert_error
    end
  end

  def test_explicit_no_ipv6_is_provider_fact_not_full_coverage
    @target['cloud']['public_ipv6'] = nil
    @target['cloud']['public_ipv6_prefix'] = nil
    @context = E.context(target: @target, run_id: 'current', started_at: (@now - 30).iso8601)
    @evidence['target_identity']['public_ipv6_prefix'] = nil
    assert_equal :valid, classify.first
  end

  def test_noncanonical_cidrs_and_bad_port_ranges
    %w[nope 192.0.2.1/24 0.0.0.0/33 2001:db8::1/64].each do |cidr|
      rule['source_ips'] = [cidr]
      assert_error
    end
    rule['source_ips'] = ['0.0.0.0/0']
    %w[0 65536 443-80 any;id].each do |port|
      rule['port'] = port
      assert_error
    end
  end

  def test_rule_shapes_and_unknown_fields
    rule['description'] = 'SECRET-CANARY'
    assert_error
    rule.delete('description')
    rule['direction'] = 'out'
    assert_error
    rule['direction'] = 'in'
    rule['protocol'] = 'icmp'
    assert_error
  end

  def test_duplicate_firewall_and_duplicate_json_fields
    @evidence['data']['firewalls'] << firewall.dup
    assert_error
    assert_equal [:error, {}], classify('{"status":"ok","status":"error"}')
    assert_equal [:error, {}], classify('{broken')
  end

  def test_malformed_metadata
    original = @evidence.dup
    { 'schema_version' => 1.0, 'collector' => {'name' => 'other', 'version' => '1'}, 'ttl_seconds' => 301,
      'run_id' => '', 'status' => 'unknown', 'scope' => {'complete' => 1, 'resource' => 'server-firewalls'} }.each do |k, v|
      @evidence = original.merge(k => v)
      assert_error
    end
  end

  def test_context_is_independent_of_collector
    @target['cloud']['server_id'] = 999
    assert_equal 42, @context.dig('target_identity', 'provider_server_id')
    assert_equal [:error, {}], classify(context: @context.merge('max_ttl_seconds' => 301))
    assert_equal [:error, {}], classify(nil, context: {})
  end

  def test_bounded_private_file_read
    Dir.mktmpdir do |dir|
      file = File.join(dir, 'provider.json')
      assert_equal [:missing, {}], E.read(file, context: @context, now: @now)
      File.write(file, JSON.generate(@evidence), perm: 0o600)
      assert_equal :valid, E.read(file, context: @context, now: @now).first
      File.chmod(0o644, file)
      assert_equal [:error, {}], E.read(file, context: @context, now: @now)
      File.chmod(0o600, file)
      File.symlink(file, file + '.link')
      assert_equal [:error, {}], E.read(file + '.link', context: @context, now: @now)
      File.mkfifo(file + '.fifo', 0o600)
      assert_equal [:error, {}], E.read(file + '.fifo', context: @context, now: @now)
      File.truncate(file, E::MAX_BYTES + 1)
      assert_equal [:error, {}], E.read(file, context: @context, now: @now)
    end
  end

  def test_actual_adapter_projection_accepted_without_credentials_in_result
    token = 'A' * 64
    server = {'server' => {'id' => 42, 'public_net' => {'ipv4' => {'ip' => '192.0.2.42'},
      'ipv6' => {'ip' => '2001:db8::/64'}, 'firewalls' => [{'id' => 10, 'status' => 'applied'}]}}}
    firewall = {'firewall' => {'id' => 10, 'rules' => [rule.merge('description' => 'SECRET-CANARY')]}}
    adapter = ProductionProviders::Hetzner.new(transport: ->(path, _) { {'/v1/servers/42' => server, '/v1/firewalls/10' => firewall}.fetch(path) })
    start = Time.now.utc.iso8601(6)
    context = E.context(target: @target, run_id: 'current', started_at: start)
    evidence = adapter.collect(target: @target, run_id: 'current', token: token,
      trusted_binding: {'project_id' => 7, 'token_sha256' => Digest::SHA256.hexdigest(token)})
    raw = JSON.generate(evidence)
    assert_equal :valid, E.classify(raw, context: context).first
    refute_includes raw, token
    refute_includes raw, 'SECRET-CANARY'
  end
end
