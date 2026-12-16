# frozen_string_literal: true
require 'minitest/autorun'
require 'tmpdir'
require_relative '../../scripts/production_plan'

class ProductionConfigTest < Minitest::Test
  def setup
    @dir = Dir.mktmpdir
    @inventory = File.join(@dir, 'inventory.yml')
    @policy = File.join(@dir, 'policy.yml')
    @data = {'schema_version'=>1, 'targets'=>{'production'=>{'provider'=>'hetzner', 'ssh'=>{'host'=>'audit.example.invalid', 'user'=>'audit', 'port'=>22, 'host_key_fingerprint'=>'SHA256:'+'a'*43}, 'cloud'=>{'project_id'=>7, 'server_id'=>42, 'public_ipv4'=>'192.0.2.42', 'public_ipv6'=>'2001:db8::42', 'public_ipv6_prefix'=>'2001:db8::/64'}, 'policy'=>'production'}}}
    @rules = {'schema_version'=>1, 'policies'=>{'production'=>{'allowed_public_tcp_ports'=>[443], 'ssh_contexts'=>%w[audit root].map { |u| {'user'=>u, 'host'=>'probe.example.invalid', 'addr'=>'192.0.2.10', 'laddr'=>'192.0.2.42', 'lport'=>22} }}}}
  end

  def teardown
    FileUtils.remove_entry(@dir)
  end

  def target = @data['targets']['production']
  def policy = @rules['policies']['production']
  def write
    File.write(@inventory, YAML.dump(@data)); File.write(@policy, YAML.dump(@rules))
  end
  def load_config
    ProductionConfig.load(inventory_path: @inventory, policy_path: @policy)
  end
  def invalid
    write
    assert_raises(ProductionConfig::Invalid) { load_config }
  end

  def test_valid_configuration_and_scopes
    write
    config = load_config
    inputs = ProductionPlan.host_inputs(config: config, target_id: 'production')
    assert_equal 'production', inputs['observation_mode']
    assert_equal policy['ssh_contexts'], inputs['ssh_contexts']
    assert_equal ['host'], ProductionPlan.build(config: config, target_id: 'production', scope: 'host')['stages']
    plan = ProductionPlan.build(config: config, target_id: 'production', scope: 'full')
    assert_equal %w[host docker provider network], plan['stages']
    assert_equal false, plan['execution_available']
    assert_equal false, plan['full_compliance']
    refute_includes plan.to_s, '192.0.2.42'
    assert_raises(ProductionConfig::Invalid) { ProductionPlan.build(config: config, target_id: 'other', scope: 'host') }
    assert_raises(ProductionConfig::Invalid) { ProductionPlan.build(config: config, target_id: 'production', scope: 'all') }
  end
  def test_unknown_key = (target['token'] = 'secret'; invalid)
  def test_root_transport = (target['ssh']['user'] = 'root'; invalid)
  def test_missing_fingerprint = (target['ssh'].delete('host_key_fingerprint'); invalid)
  def test_bad_fingerprint = (target['ssh']['host_key_fingerprint'] = 'auto'; invalid)
  def test_invalid_numeric_host = (target['ssh']['host'] = '999.1.1.1'; invalid)
  def test_root_context_wrong_port = (policy['ssh_contexts'][1]['lport'] = 2222; invalid)
  def test_unknown_provider = (target['provider'] = 'other'; invalid)
  def test_unknown_policy = (target['policy'] = 'other'; invalid)
  def test_incorrect_port_type = (target['ssh']['port'] = '22'; invalid)
  def test_ssh_injection = (target['ssh']['host'] = 'foo;id'; invalid)
  def test_context_injection = (policy['ssh_contexts'][0]['host'] = 'foo,addr=evil'; invalid)
  def test_root_context_missing = (policy['ssh_contexts'].pop; invalid)
  def test_audit_context_wrong_port = (policy['ssh_contexts'][0]['lport'] = 2222; invalid)
  def test_duplicate_ports = (policy['allowed_public_tcp_ports'] = [443,443]; invalid)
  def test_ipv6_wrong_family = (target['cloud']['public_ipv6'] = '192.0.2.1'; invalid)
  def test_ipv4_prefix = (target['cloud']['public_ipv4'] = '192.0.2.1/24'; invalid)
  def test_server_id_wrong_type = (target['cloud']['server_id'] = '42'; invalid)
  def test_version = (@data['schema_version'] = 1.0; invalid)
  def test_duplicate_mapping
    write; File.open(@inventory, 'a') { |f| f.puts 'schema_version: 1' }
    assert_raises(ProductionConfig::Invalid) { load_config }
  end
  def test_alias
    write; File.write(@inventory, "schema_version: 1\ntargets: &x {}\nother: *x\n")
    assert_raises(ProductionConfig::Invalid) { load_config }
  end
  def test_multiple_documents
    write; File.open(@inventory, 'a') { |f| f.puts "---\nschema_version: 1" }
    assert_raises(ProductionConfig::Invalid) { load_config }
  end
  def test_oversize
    write; File.write(@inventory, 'x' * (ProductionConfig::MAX_BYTES + 1))
    assert_raises(ProductionConfig::Invalid) { load_config }
  end
  def test_symlink
    write; File.rename(@inventory, @inventory + '.real'); File.symlink(@inventory + '.real', @inventory)
    assert_raises(ProductionConfig::Invalid) { load_config }
  end
  def test_provider_unavailable
    assert_instance_of ProductionProviders::Hetzner, ProductionProviders.resolve('hetzner')
    assert_raises(ProductionProviders::Unavailable) { ProductionProviders.resolve('other') }
    assert_raises(ProductionProviders::Unavailable) { ProductionProviders::Adapter.new.collect(server_id: 42, run_id: 'r') }
  end
end
