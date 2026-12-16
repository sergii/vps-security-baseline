# frozen_string_literal: true
require 'minitest/autorun'
require 'tmpdir'
require_relative '../../scripts/production_provider_input_binding'

class ProductionProviderInputBindingTest < Minitest::Test
  B = ProductionProviderInputBinding
  def setup
    @nonce = 'a' * 64
    @inputs = { 'context' => '{"run_id":"current"}', 'policy' => '{"allowed_public_tcp_ports":[443]}', 'provider' => '{"status":"ok"}' }
  end

  def challenge(nonce: @nonce, inputs: @inputs)
    B.challenge(nonce: nonce, inputs: inputs)
  end

  def test_exact_bytes_and_nonce
    expected = challenge
    assert_match B::HEX, expected
    assert_equal expected, challenge(inputs: @inputs.to_a.reverse.to_h)
    refute_equal expected, challenge(nonce: 'b' * 64)
    @inputs.each_key do |key|
      refute_equal expected, challenge(inputs: @inputs.merge(key => @inputs[key] + "\n"))
    end
  end

  def test_invalid_inputs
    [nil, 'a' * 63, 'g' * 64].each { |nonce| assert_raises(ArgumentError) { challenge(nonce: nonce) } }
    [@inputs.merge('extra' => 'x'), @inputs.reject { |key, _| key == 'provider' }, @inputs.merge('provider' => ''), @inputs.merge('policy' => 'x' * (B::MAX_BYTES['policy'] + 1))].each do |inputs|
      assert_raises(ArgumentError) { challenge(inputs: inputs) }
    end
  end

  def test_private_regular_read
    Dir.mktmpdir do |dir|
      path = File.join(dir, 'input')
      File.write(path, 'exact', perm: 0o600)
      assert_equal 'exact', B.read_raw(path, 5)
      assert_raises(ArgumentError) { B.read_raw(path, 4) }
      File.chmod(0o644, path)
      assert_raises(ArgumentError) { B.read_raw(path, 5) }
      File.symlink(path, path + '.link')
      assert_raises(SystemCallError) { B.read_raw(path + '.link', 5) }
      File.mkfifo(path + '.fifo', 0o600)
      assert_raises(ArgumentError) { B.read_raw(path + '.fifo', 5) }
    end
  end
end
