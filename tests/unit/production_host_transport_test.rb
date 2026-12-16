# frozen_string_literal: true
require 'minitest/autorun'
require_relative '../../scripts/production_host_transport'

class ProductionHostTransportTest < Minitest::Test
  def setup
    @root = Dir.mktmpdir
    @checkout = File.join(@root, 'checkout')
    @artifacts = File.join(@root, 'artifacts')
    FileUtils.mkdir_p(File.join(@checkout, 'profiles/host'))
    FileUtils.mkdir_p(File.join(@checkout, 'runtime'))
    Dir.mkdir(@artifacts, 0o700)
    @image = File.join(@checkout, 'runtime/cinc-image.txt')
    File.write(@image, "cincproject/auditor@sha256:#{'a' * 64}\n")
    @key = File.join(@root, 'key')
    File.write(@key, 'SYNTHETIC-KEY-CANARY', perm: 0o600)
    type = 'ssh-ed25519'
    blob = [type.bytesize].pack('N') + type + [32].pack('N') + 'k' * 32
    @known = File.join(@root, 'known_hosts')
    File.write(@known, "[audit.example.invalid]:2222 #{type} #{Base64.strict_encode64(blob)}\n")
    ssh = {'host'=>'audit.example.invalid', 'port'=>2222, 'user'=>'audit', 'host_key_fingerprint'=>'SHA256:'+Base64.strict_encode64(Digest::SHA256.digest(blob)).delete_suffix('=')}
    @config = {'targets'=>{'production'=>{'provider'=>'hetzner','policy'=>'strict','ssh'=>ssh}}, 'policies'=>{'strict'=>{'ssh_contexts'=>[{'user'=>'audit','host'=>'probe.example.invalid','addr'=>'192.0.2.10','laddr'=>'192.0.2.42','lport'=>2222}]}}}
  end

  def teardown = FileUtils.remove_entry(@root)

  def prepare(**options)
    ProductionHostTransport.prepare(config: @config, target_id: 'production', checkout: @checkout, artifacts_root: @artifacts, private_key: @key, known_hosts: @known, **options)
  end

  def rejects
    assert_raises(ProductionConfig::Invalid) { prepare }
    assert_empty Dir.children(@artifacts)
  end

  def test_candidate_is_not_an_execution
    r = prepare
    assert_equal false, r[:authenticated]
    assert_equal false, r[:execution_available]
    assert_empty Dir.children(r[:reports])
    assert_includes r[:argv], '--pull=never'
    assert_includes r[:argv], 'ssh://production'
    assert_includes r[:argv], 'no-new-privileges'
    assert_includes r[:argv], 'json:/artifacts/host.json'
    assert_includes r[:argv], "type=bind,src=#{@key},dst=/client-key,readonly"
    refute_includes r[:argv].join(' '), 'SYNTHETIC-KEY-CANARY'
    refute_includes r[:argv].join(' '), 'docker.sock'
    refute_includes r[:argv].join(' '), 'SSH_AUTH_SOCK'
    config = JSON.parse(File.read(File.join(r[:directory], 'config/config.json')))
    ssh = config.dig('credentials','ssh','production')
    assert_equal ['/client-key'], ssh['key_files']
    assert_equal true, ssh['verify_host_key']
    assert_equal 2222, ssh['port']
    assert_equal 'production', YAML.safe_load_file(File.join(r[:directory], 'config/inputs.yml'))['observation_mode']
    assert_equal 0o700, File.stat(r[:directory]).mode & 0o777
    assert_equal 0o600, File.stat(File.join(r[:directory], 'config/config.json')).mode & 0o777
  end

  def test_wrong_pin
    @config['targets']['production']['ssh']['host_key_fingerprint'] = 'SHA256:' + 'a' * 43
    rejects
  end

  def test_floating_image
    File.write(@image, 'cincproject/auditor:7')
    rejects
  end

  def test_key_permissions
    File.chmod(0o644, @key)
    rejects
  end

  def test_key_symlink
    File.rename(@key, @key + '.real')
    File.symlink(@key + '.real', @key)
    rejects
  end

  def test_artifacts_permissions
    File.chmod(0o755, @artifacts)
    rejects
  end

  def test_mount_injection
    File.rename(@key, @key + ',readonly=false')
    @key += ',readonly=false'
    rejects
  end

  def test_fresh_directories
    refute_equal prepare[:directory], prepare[:directory]
  end
  def test_binding_challenge_is_explicit_and_validated
    r = prepare(binding_challenge: 'a' * 64)
    assert_equal 'a' * 64, YAML.safe_load_file(File.join(r[:directory], 'config/inputs.yml'))['binding_challenge']
    assert_raises(ProductionConfig::Invalid) { prepare(binding_challenge: 'invalid; id') }
  end
end
