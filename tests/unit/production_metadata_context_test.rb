# frozen_string_literal: true
require 'minitest/autorun'
require 'tmpdir'
require_relative '../../scripts/production_metadata_context'

class ProductionMetadataContextTest < Minitest::Test
  M = ProductionMetadataContext
  Result = Struct.new(:exit_status, :stdout)

  def setup
    @target = { 'provider' => 'hetzner', 'cloud' => { 'server_id' => 42, 'public_ipv4' => '192.0.2.42' },
      'ssh' => { 'host' => 'fixture.invalid', 'port' => 22, 'user' => 'audit', 'host_key_fingerprint' => 'SHA256:' + 'a' * 43 } }
    @descriptor = ProductionHostBinding.descriptor(config: { 'targets' => { 'web' => @target } }, target_id: 'web', run_id: '1' * 24)
    @context = M.build(descriptor: @descriptor, target: @target)
    @calls = []
    @results = [Result.new(0, @context.fetch('challenge')), Result.new(0, "42\n200"), Result.new(0, "192.0.2.42\n200")]
  end

  def observe
    M.observe(context: @context, command: ->(cmd) { @calls << cmd; @results.shift })
  end

  def test_challenge_commits_to_expected_provider_identity
    assert_equal @context, M.build(descriptor: @descriptor, target: @target)
    @target['cloud']['server_id'] = 43
    refute_equal @context['challenge'], M.build(descriptor: @descriptor, target: @target)['challenge']
    assert_equal 42, @context.dig('expected', 'provider_server_id')
  end

  def test_descriptor_must_match_target_endpoint
    @target['ssh']['port'] = 2222
    assert_raises(ProductionConfig::Invalid) { M.build(descriptor: @descriptor, target: @target) }
  end

  def test_match_uses_three_fixed_commands
    assert_equal [true, :valid], observe
    assert_equal 3, @calls.size
    assert_equal "/usr/bin/printf '%s' '#{@context.fetch('challenge')}'", @calls.first
    assert @calls[1].end_with?('/metadata/instance-id')
    assert @calls[2].end_with?('/metadata/public-ipv4')
  end

  def test_unbound_does_not_query_metadata
    @results[0] = Result.new(0, 'other')
    assert_equal [false, :error], observe
    assert_equal 1, @calls.size
  end

  def test_missing_and_mismatch
    @results[1] = Result.new(7, '')
    assert_equal [true, :missing], observe
    setup
    @results[1] = Result.new(0, "43\n200")
    @results[2] = Result.new(7, '')
    assert_equal [true, :error], observe
  end

  def test_bad_context_never_executes
    @context['challenge'] = 'not-hex;id'
    assert_equal [false, :error], observe
    assert_empty @calls
  end

  def test_private_context_file
    Dir.mktmpdir do |dir|
      path = File.join(dir, 'context.json')
      File.write(path, JSON.generate(@context), perm: 0o600)
      assert_equal @context, M.read(path)
      File.chmod(0o644, path)
      assert_raises(ProductionConfig::Invalid) { M.read(path) }
      File.symlink(path, path + '.link')
      assert_raises(SystemCallError) { M.read(path + '.link') }
    end
  end

  def test_inventory_exact_gates
    specs = M.specs(@context)
    assert_equal [M::BINDING, M::INTEGRITY, M::AVAILABLE], specs.map { |s| s[:id] }
    assert_equal [:integrity, :integrity, :availability], specs.map { |s| s[:gate] }
    assert_equal [[M::PROFILE, M::BINDING], [M::PROFILE, M::INTEGRITY]], specs.last[:requires]
    assert_equal [["metadata SSH binding observed #{@context.fetch('challenge')}"]], specs.first[:assertion_labels]
  end
end
