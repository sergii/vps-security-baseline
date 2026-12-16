# frozen_string_literal: true
require 'minitest/autorun'
require 'tmpdir'
require 'fileutils'
require_relative '../../scripts/production_provider_profile'
require_relative '../../scripts/production_provider_inventory'

class ProductionProviderProfileTest < Minitest::Test
  P = ProductionProviderProfile
  def setup
    @dir = Dir.mktmpdir
    @now = Time.utc(2026, 12, 16, 1, 0, 30)
    @target = { 'provider' => 'hetzner', 'cloud' => { 'server_id' => 42, 'public_ipv4' => '192.0.2.42',
      'public_ipv6' => nil, 'public_ipv6_prefix' => nil } }
    @context = ProductionProviderEvidence.context(target: @target, run_id: 'run', started_at: (@now - 10).iso8601)
    @policy = { 'allowed_public_tcp_ports' => [443, 80] }
    @evidence = { 'schema_version' => 1, 'collector' => ProductionProviderEvidence::COLLECTOR,
      'run_id' => 'run', 'collected_at' => @now.iso8601, 'ttl_seconds' => 60, 'status' => 'ok',
      'target_identity' => @context.fetch('target_identity'), 'scope' => { 'complete' => true, 'resource' => 'server-firewalls' },
      'data' => { 'firewalls' => [] } }
    save('context', @context); save('policy', @policy); save('provider', @evidence)
  end
  def teardown = FileUtils.remove_entry(@dir)
  def save(name, value) = File.write(File.join(@dir, "#{name}.json"), JSON.generate(value), perm: 0o600)
  def snapshot = P.snapshot(@dir, now: @now)
  def test_valid_observations_are_not_policy_verdict
    assert_equal [:valid, { 'firewalls' => [] }, [443, 80]], snapshot
  end
  def test_missing_evidence_not_invalid_policy
    File.unlink(File.join(@dir, 'provider.json'))
    assert_equal [:missing, {}, [443, 80]], snapshot
  end
  def test_invalid_policy_even_when_evidence_missing
    File.unlink(File.join(@dir, 'provider.json'))
    [[0], [65_536], [443, 443], ['443'], nil].each do |ports|
      save('policy', { 'allowed_public_tcp_ports' => ports })
      assert_equal [:error, {}, []], snapshot
    end
  end
  def test_unknown_policy_fields_and_duplicate_json
    save('policy', @policy.merge('secret' => 'SECRET-CANARY'))
    assert_equal [:error, {}, []], snapshot
    File.write(File.join(@dir, 'policy.json'), '{"allowed_public_tcp_ports":[],"allowed_public_tcp_ports":[443]}')
    assert_equal [:error, {}, []], snapshot
  end
  def test_context_and_policy_must_be_private_and_regular
    %w[context policy].each do |name|
      path = File.join(@dir, "#{name}.json")
      File.chmod(0o644, path)
      assert_equal [:error, {}, []], snapshot
      File.chmod(0o600, path)
      File.rename(path, path + '.real'); File.symlink(path + '.real', path)
      assert_equal [:error, {}, []], snapshot
      File.unlink(path); File.rename(path + '.real', path)
    end
  end
  def test_missing_context_is_error
    File.unlink(File.join(@dir, 'context.json'))
    assert_equal [:error, {}, []], snapshot
  end
  def test_inventory_dependencies
    specs = ProductionProviderInventory.specs
    assert_equal 5, specs.size
    assert_equal :integrity, specs.first[:gate]
    assert_equal :availability, specs[1][:gate]
    assert_equal [[ProductionProviderInventory::PROFILE, ProductionProviderInventory::INTEGRITY]], specs[1][:requires]
    specs.drop(2).each do |s|
      assert_equal [[ProductionProviderInventory::PROFILE, ProductionProviderInventory::INTEGRITY], [ProductionProviderInventory::PROFILE, ProductionProviderInventory::AVAILABILITY]], s[:requires]
      assert_equal 1, s[:assertion_count]
    end
  end
end
