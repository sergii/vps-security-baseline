# frozen_string_literal: true
require 'minitest/autorun'
require 'open3'
require 'rbconfig'
require_relative '../../scripts/production_host_package'

class ProductionHostPackageTest < Minitest::Test
  P = ProductionHostPackage
  def setup
    @root = Dir.mktmpdir
    @artifacts = File.join(@root, 'artifacts')
    Dir.mkdir(@artifacts, 0o700)
    @inventory = File.join(@root, 'inventory.yml')
    @policy = File.join(@root, 'policy.yml')
    @known = File.join(@root, 'known_hosts')
    type = 'ssh-ed25519'
    blob = [type.bytesize].pack('N') + type + [32].pack('N') + 'k' * 32
    File.write(@known, "[fixture.invalid]:2222 #{type} #{Base64.strict_encode64(blob)}\n")
    ssh = { 'host' => 'fixture.invalid', 'port' => 2222, 'user' => 'audit',
      'host_key_fingerprint' => 'SHA256:' + Base64.strict_encode64(Digest::SHA256.digest(blob)).delete_suffix('=') }
    @data = { 'schema_version' => 1, 'targets' => { 'web-01' => { 'provider' => 'hetzner', 'policy' => 'strict', 'ssh' => ssh,
      'cloud' => { 'project_id' => 1, 'server_id' => 2, 'public_ipv4' => '192.0.2.20', 'public_ipv6' => nil, 'public_ipv6_prefix' => nil } } } }
    contexts = %w[audit root].map { |u| { 'user' => u, 'host' => 'probe.invalid', 'addr' => '192.0.2.10', 'laddr' => '192.0.2.20', 'lport' => 2222 } }
    File.write(@policy, YAML.dump('schema_version' => 1, 'policies' => { 'strict' => { 'ssh_contexts' => contexts, 'allowed_public_tcp_ports' => [2222] } }))
    File.write(@inventory, YAML.dump(@data))
  end
  def teardown = FileUtils.remove_entry(@root)

  def prepare(target = 'web-01')
    P.prepare(inventory_path: @inventory, policy_path: @policy, target_id: target, artifacts_root: @artifacts, known_hosts: @known)
  end

  def test_fixed_package_without_private_key_or_execution
    name = prepare
    assert_match(/\Aproduction-host\.[0-9a-f]{24}\z/, name)
    path = File.join(@artifacts, name)
    assert_equal %w[config reports run.json], Dir.children(path).sort
    assert_equal %w[config.json inputs.yml known_hosts ssh_config], Dir.children(File.join(path, 'config')).sort
    assert_empty Dir.children(File.join(path, 'reports'))
    manifest = JSON.parse(File.read(File.join(path, 'run.json')))
    assert_equal 1, manifest['schema_version']
    assert_equal 'host', manifest['scope']
    assert_equal 'strict', manifest['policy']
    assert_equal name.split('.').last, manifest.dig('binding', 'run_id')
    assert_equal 'web-01', manifest.dig('binding', 'target_id')
    assert_equal ProductionHostBinding.challenge(manifest['binding']), manifest.dig('binding', 'challenge')
    assert_equal manifest.dig('binding', 'challenge'), YAML.safe_load_file(File.join(path, 'config/inputs.yml'))['binding_challenge']
    config = JSON.parse(File.read(File.join(path, 'config/config.json')))
    assert_equal ['/client-key'], config.dig('credentials', 'ssh', 'production', 'key_files')
    assert_equal 2222, config.dig('credentials', 'ssh', 'production', 'port')
    assert_equal 0o700, File.stat(path).mode & 0o777
    assert_equal 0o700, File.stat(File.join(path, 'config')).mode & 0o777
    assert_equal 0o600, File.stat(File.join(path, 'run.json')).mode & 0o777
  end

  def test_fresh_packages
    first = prepare
    second = prepare
    refute_equal first, second
    refute_equal JSON.parse(File.read(File.join(@artifacts, first, 'run.json'))).dig('binding', 'challenge'),
      JSON.parse(File.read(File.join(@artifacts, second, 'run.json'))).dig('binding', 'challenge')
  end

  def test_unknown_target_refused_without_artifacts
    assert_raises(ProductionConfig::Invalid) { prepare('other') }
    assert_empty Dir.children(@artifacts)
  end

  def test_wrong_known_host_refused_and_partial_package_removed
    File.write(@known, File.read(@known).sub('fixture.invalid', 'other.invalid'))
    assert_raises(ProductionConfig::Invalid) { prepare }
    assert_empty Dir.children(@artifacts)
  end

  def test_unsafe_artifact_root_refused
    File.chmod(0o755, @artifacts)
    assert_raises(ProductionConfig::Invalid) { prepare }
    assert_empty Dir.children(@artifacts)
  end

  def test_private_entrypoint_exact_stdout_and_error_sanitization
    script = File.expand_path('../../scripts/production_host_package.rb', __dir__)
    args = [RbConfig.ruby, script, 'prepare', @inventory, @policy, 'web-01', @artifacts, @known]
    stdout, stderr, status = Open3.capture3(*args)
    assert status.success?, stderr
    assert_match(/\Aproduction-host\.[0-9a-f]{24}\n\z/, stdout)
    assert_empty stderr
    assert File.file?(File.join(@artifacts, stdout.strip, 'run.json'))
    stdout, stderr, status = Open3.capture3(*args, 'SECRET-CANARY')
    assert_equal 1, status.exitstatus
    assert_empty stdout
    assert_equal "baselinectl: host package preparation failed\n", stderr
  end
end
