# frozen_string_literal: true
require 'minitest/autorun'
require_relative '../../profiles/identity/libraries/identity_contract'

class IdentityContractTest < Minitest::Test
  def setup
    @now = Time.utc(2026, 12, 15, 0, 0, 10)
    @d = { 'fingerprint' => "SHA256:#{'a' * 43}", 'instance_id' => 'b' * 64,
      'private_ipv4' => '10.90.0.2', 'run_id' => 'c' * 24, 'scope' => 'private-lab',
      'server_id' => 101, 'started_at' => '2026-12-15T00:00:00Z', 'ttl_seconds' => 60 }
  end

  def observation(layer)
    { 'collected_at' => '2026-12-15T00:00:05Z', 'facts' => IdentityContract.expected(@d, layer),
      'layer' => layer, 'run_id' => @d['run_id'], 'status' => 'ok' }
  end

  def classify(layer, evidence)
    IdentityContract.classify(@d, layer, evidence, now: @now)
  end

  def test_descriptor_returns_boolean
    assert_equal true, IdentityContract.valid_descriptor?(@d)
    @d['scope'] = 'public'
    assert_equal false, IdentityContract.valid_descriptor?(@d)
  end

  def test_all_matching_layers
    IdentityContract::LAYERS.each { |layer| assert_equal :valid, classify(layer, observation(layer)) }
  end

  def test_missing_partial_and_unavailable
    assert_equal :missing, classify('ssh', nil)
    e = observation('ssh')
    e['facts'].delete('fingerprint')
    assert_equal :missing, classify('ssh', e)
    e['status'] = 'unavailable'
    assert_equal :missing, classify('ssh', e)
  end

  def test_contradiction_precedes_staleness
    e = observation('docker')
    e['facts']['private_ipv4'] = '10.90.0.3'
    e['collected_at'] = '2026-12-14T00:00:00Z'
    assert_equal :error, classify('docker', e)
  end

  def test_wrong_run_is_missing
    e = observation('provider')
    e['run_id'] = 'previous-run'
    assert_equal :missing, classify('provider', e)
  end

  def test_future_and_impossible_time_are_errors
    e = observation('network')
    e['collected_at'] = '2026-12-15T00:00:11Z'
    assert_equal :error, classify('network', e)
    e['collected_at'] = '2026-02-30T00:00:00Z'
    assert_equal :error, classify('network', e)
  end

  def test_expired_observation
    @now += 61
    assert_equal :missing, classify('network', observation('network'))
  end

  def test_invalid_fields_and_type
    e = observation('provider')
    e['facts']['server_id'] = 101.0
    assert_equal :error, classify('provider', e)
    e = observation('provider')
    e['facts']['untrusted'] = true
    assert_equal :error, classify('provider', e)
  end
end
