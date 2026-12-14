# frozen_string_literal: true
require 'minitest/autorun'
require_relative '../../profiles/evidence/libraries/evidence_contract'
require_relative '../acceptance/phase-b/evidence_cases'

class EvidenceContractTest < Minitest::Test
  def setup
    @context = EvidenceCases.context
    @envelope = EvidenceCases.envelope(@context)
  end

  def state
    EvidenceContract.validate(@envelope, @context)
  end

  def test_valid
    assert_equal :valid, state
  end

  def test_unknown_schema_and_collector
    @envelope['schema_version'] = 2
    assert_equal :error, state
    @envelope['schema_version'] = 1
    @envelope['collector'] = { 'name' => 'other', 'version' => '1' }
    assert_equal :error, state
  end

  def test_missing_run
    @envelope['run_id'] = 'old'
    assert_equal :missing, state
  end

  def test_policy_ttl_cannot_be_extended
    @context['max_ttl_seconds'] = 10
    @envelope['ttl_seconds'] = 9999
    assert_equal :missing, state
  end

  def test_future_and_invalid_time
    @envelope['collected_at'] = '2026-12-14T12:01:01Z'
    assert_equal :error, state
    @envelope['collected_at'] = 'bad'
    assert_equal :error, state
  end

  def test_missing_binding
    @context['identity_binding_verified'] = false
    assert_equal :missing, state
  end

  def test_wrong_identity_even_if_stale
    @envelope['run_id'] = 'old'
    @envelope['target_identity']['provider_server_id'] = 999
    assert_equal :error, state
  end

  def test_equivalent_ipv6
    @envelope['target_identity']['public_ipv6'] = '2001:0db8:0:0:0:0:0:5'
    assert_equal :valid, state
  end

  def test_missing_identity
    @envelope['target_identity'].delete('ssh_host_key_fingerprint')
    assert_equal :missing, state
  end

  def test_missing_ports
    @envelope['scope']['ports'] = [443]
    assert_equal :missing, state
  end

  def test_wrong_vantage_and_invalid_port
    @envelope['scope']['vantage'] = 'private'
    assert_equal :error, state
    @envelope['scope']['vantage'] = 'external-fixture'
    @envelope['scope']['ports'] = [0]
    assert_equal :error, state
  end

  def test_missing_and_bad_data
    @envelope.delete('data')
    assert_equal :missing, state
    @envelope['data'] = { 'listener_exposed' => 'false' }
    assert_equal :error, state
  end

  def test_missing_credentials_and_technical_error
    @envelope['status'] = 'missing_credentials'
    assert_equal :missing, state
    @envelope['status'] = 'error'
    assert_equal :error, state
  end
end
