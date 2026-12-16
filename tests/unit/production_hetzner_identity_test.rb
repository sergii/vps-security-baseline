# frozen_string_literal: true
require 'minitest/autorun'
require_relative '../../scripts/production_hetzner_identity'

class ProductionHetznerIdentityTest < Minitest::Test
  I = ProductionHetznerIdentity
  Result = Struct.new(:exit_status, :stdout)

  def setup
    @target = { 'provider' => 'hetzner', 'cloud' => { 'server_id' => 42, 'public_ipv4' => '192.0.2.42' } }
    @replies = [Result.new(0, "42\n\n200"), Result.new(0, "192.0.2.42\n200")]
    @commands = []
  end

  def observe
    I.observe(target: @target, command: ->(cmd) { @commands << cmd; @replies.shift })
  end

  def test_matching_metadata_is_observation_only
    assert_equal [:valid, { 'provider_server_id' => 42, 'public_ipv4' => '192.0.2.42' }], observe
    assert_equal 2, @commands.size
    assert @commands[0].end_with?('/metadata/instance-id')
    assert @commands[1].end_with?('/metadata/public-ipv4')
    @commands.each do |cmd|
      assert cmd.start_with?('/usr/bin/curl -q ')
      assert_includes cmd, "--noproxy '*'"
      assert_includes cmd, "--proto '=http'"
      assert_includes cmd, '--max-time 4'
      assert_includes cmd, '--max-filesize 128'
      refute_includes cmd, '--location'
    end
  end

  def test_missing_metadata
    @replies[0] = Result.new(28, 'SECRET-CANARY')
    assert_equal [:missing, {}], observe
    assert_equal 2, @commands.size
  end

  def test_missing_curl
    @replies.map! { Result.new(127, '') }
    assert_equal [:missing, {}], observe
  end

  def test_wrong_server_id_outranks_unavailability
    @replies = [Result.new(0, "43\n200"), Result.new(7, '')]
    assert_equal [:error, {}], observe
    assert_equal 2, @commands.size
  end

  def test_wrong_address_outranks_unavailability
    @replies = [Result.new(22, ''), Result.new(0, "192.0.2.43\n200")]
    assert_equal [:error, {}], observe
  end

  def test_invalid_body_never_returned
    ["42  \n200", "42\n43\n200", "042\n200", "0\n200", "42\n302", "42\n200\n", 'SECRET-CANARY', '1' * 129 + "\n200"].each do |raw|
      assert_equal [:error, nil], I.parse('provider_server_id', Result.new(0, raw))
    end
  end

  def test_bad_ip
    ["2001:db8::42\n200", "192.0.2.42/24\n200", "192.0.2.042\n200", "192.0.2.42\n404"].each do |raw|
      assert_equal [:error, nil], I.parse('public_ipv4', Result.new(0, raw))
    end
  end

  def test_unknown_exit_and_noninteger_exit
    [63, 2, 0.0, 28.0, '0'].each do |code|
      assert_equal [:error, nil], I.parse('provider_server_id', Result.new(code, "42\n200"))
    end
  end

  def test_valid_crlf
    assert_equal [:valid, 42], I.parse('provider_server_id', Result.new(0, "42\r\n\n200"))
  end

  def test_invalid_expected_identity_does_not_execute
    @target['cloud']['server_id'] = '42;id'
    assert_equal [:error, {}], observe
    assert_empty @commands
  end

  def test_unexpected_executor_exception_is_sanitized
    assert_equal [:error, {}], I.observe(target: @target, command: ->(_) { raise 'SECRET-CANARY' })
  end

  def test_fixed_fields_only
    assert_raises(KeyError) { I.metadata_command('user-data') }
  end
end
