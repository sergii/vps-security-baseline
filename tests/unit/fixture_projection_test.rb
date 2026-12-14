# frozen_string_literal: true
require 'minitest/autorun'
require_relative '../../collectors/fixture_projection'
require_relative '../acceptance/phase-b/evidence_cases'

class FixtureProjectionTest < Minitest::Test
  def setup
    @context = EvidenceCases.context
    @raw = { 'target_identity' => @context.fetch('target_identity').dup, 'status' => 'ok',
      'scope' => @context.fetch('scope').merge('complete' => true), 'listener_exposed' => false,
      'credentials' => { 'token' => 'SECRET_CANARY' } }
  end

  def test_allowlisted_fields_only
    e = FixtureProjection.project(@raw, @context)
    assert_equal 'ok', e['status']
    assert_equal({ 'listener_exposed' => false }, e['data'])
    refute_includes JSON.generate(e), 'SECRET_CANARY'
  end

  def test_untrusted_identity_value_not_copied
    @raw['target_identity']['ssh_host_key_fingerprint'] = 'SECRET_CANARY'
    e = FixtureProjection.project(@raw, @context)
    assert_equal 'error', e['status']
    refute_includes JSON.generate(e), 'SECRET_CANARY'
  end

  def test_malformed_payload_not_copied
    @raw['listener_exposed'] = 'SECRET_CANARY'
    e = FixtureProjection.project(@raw, @context)
    assert_equal 'error', e['status']
    refute_includes JSON.generate(e), 'SECRET_CANARY'
  end
end
