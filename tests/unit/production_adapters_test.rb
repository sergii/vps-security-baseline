# frozen_string_literal: true
require 'minitest/autorun'
require 'tmpdir'
require 'fileutils'
require_relative '../../scripts/production_ssh'
require_relative '../../scripts/production_provider'

class ProductionAdaptersTest < Minitest::Test
  def setup
    @dir = Dir.mktmpdir
    @known = File.join(@dir, 'known_hosts')
    type = 'ssh-ed25519'
    blob = [type.bytesize].pack('N') + type + [32].pack('N') + 'k'*32
    @key = Base64.strict_encode64(blob)
    @ssh = {'host'=>'audit.example.invalid', 'port'=>2222, 'user'=>'audit', 'host_key_fingerprint'=>'SHA256:'+Base64.strict_encode64(Digest::SHA256.digest(blob)).delete_suffix('=')}
    @line = "[audit.example.invalid]:2222 #{type} #{@key}\n"
    File.write(@known, @line)
    @target = {'provider'=>'hetzner', 'cloud'=>{'project_id'=>7, 'server_id'=>42, 'public_ipv4'=>'192.0.2.42', 'public_ipv6'=>'2001:db8::42', 'public_ipv6_prefix'=>'2001:db8::/64'}}
    @token = 'A'*64
    @binding = {'project_id'=>7, 'token_sha256'=>Digest::SHA256.hexdigest(@token)}
    @net = {'ipv4'=>{'ip'=>'192.0.2.42'}, 'ipv6'=>{'ip'=>'2001:db8::/64'}, 'firewalls'=>[{'id'=>10,'status'=>'applied'}]}
    @rule = {'direction'=>'in','protocol'=>'tcp','port'=>'443','source_ips'=>['0.0.0.0/0','::/0'],'description'=>'SECRET-CANARY'}
    @server = {'server'=>{'id'=>42,'public_net'=>@net,'name'=>'SECRET-CANARY'}}
    @firewall = {'firewall'=>{'id'=>10,'rules'=>[@rule]}}
    @calls = []
    @adapter = ProductionProviders::Hetzner.new(transport: ->(path, token) do
      @calls << path
      raise 'unexpected token' unless token == @token
      {'/v1/servers/42'=>@server, '/v1/firewalls/10'=>@firewall}.fetch(path)
    end)
  end
  def teardown = FileUtils.remove_entry(@dir)
  def prepare = ProductionSSH.prepare(ssh: @ssh, known_hosts_path: @known)
  def collect = @adapter.collect(target: @target, run_id: 'run-1', token: @token, trusted_binding: @binding)
  def invalid_ssh = assert_raises(ProductionConfig::Invalid) { prepare }
  def assert_provider_error
    result = collect
    assert_equal 'error', result['status']
    assert_equal false, result.dig('scope','complete')
    assert_equal({}, result['data'])
  end
  def test_ssh_pin
    result = prepare
    assert_equal @line, result[:known_hosts]
    assert_equal false, result[:authenticated]
    assert_equal true, result.dig(:config,'credentials','ssh','production','verify_host_key')
    assert_equal 2222, result.dig(:config,'credentials','ssh','production','port')
  end
  def test_ssh_wrong_pin = (@ssh['host_key_fingerprint']='SHA256:'+'a'*43; invalid_ssh)
  def test_ssh_wrong_host = (@ssh['host']='other.example.invalid'; invalid_ssh)
  def test_ssh_wrong_port = (@ssh['port']=22; invalid_ssh)
  def test_ssh_multiple_keys = (File.write(@known,@line*2); invalid_ssh)
  def test_ssh_wildcard = (File.write(@known,"* ssh-ed25519 #{@key}\n"); invalid_ssh)
  def test_ssh_marker = (File.write(@known,"@cert-authority #{@line}"); invalid_ssh)
  def test_ssh_key_type_mismatch = (File.write(@known,@line.sub('ssh-ed25519','ssh-rsa')); invalid_ssh)
  def test_ssh_symlink = (File.rename(@known,@known+'.real'); File.symlink(@known+'.real',@known); invalid_ssh)
  def test_ssh_ipv6
    @ssh['host']='2001:db8::42'; File.write(@known,@line.sub('audit.example.invalid',@ssh['host']))
    assert_equal false, prepare[:authenticated]
  end
  def test_provider_collects_facts_only
    result = collect
    assert_equal 'ok', result['status']
    assert_equal true, result.dig('scope','complete')
    assert_equal ['/v1/servers/42','/v1/firewalls/10'], @calls
    assert_equal '443', result.dig('data','firewalls',0,'rules',0,'port')
    refute_includes result.to_s, @token
    refute_includes result.to_s, 'SECRET-CANARY'
    refute result.key?('verdict')
  end
  def test_missing_token
    @token = nil
    assert_equal 'missing_credentials', collect['status']
    assert_empty @calls
  end
  def test_wrong_project = (@binding['project_id']=9; assert_provider_error; assert_empty @calls)
  def test_wrong_token_hash = (@binding['token_sha256']='0'*64; assert_provider_error; assert_empty @calls)
  def test_wrong_server = (@server['server']['id']=43; assert_provider_error)
  def test_wrong_ipv4 = (@net['ipv4']['ip']='192.0.2.43'; assert_provider_error)
  def test_wrong_ipv6_prefix = (@net['ipv6']['ip']='2001:db8:1::/64'; assert_provider_error)
  def test_wrong_ipv6_prefix_length = (@net['ipv6']['ip']='2001:db8::/48'; assert_provider_error)
  def test_missing_ipv6 = (@net.delete('ipv6'); assert_provider_error)
  def test_explicit_absent_ipv6
    @target['cloud']['public_ipv6']=nil; @target['cloud']['public_ipv6_prefix']=nil; @net['ipv6']=nil
    assert_equal 'ok', collect['status']
    assert_nil collect.dig('target_identity','public_ipv6_prefix')
  end
  def test_wrong_firewall = (@firewall['firewall']['id']=11; assert_provider_error)
  def test_duplicate_firewall = (@net['firewalls']*=2; assert_provider_error)
  def test_invalid_rule_port = (@rule['port']='443;id'; assert_provider_error)
  def test_invalid_rule_range = (@rule['port']='500-443'; assert_provider_error)
  def test_invalid_rule_address = (@rule['source_ips']=['nope']; assert_provider_error)
  def test_pending_attachment_is_fact
    @net['firewalls'][0]['status']='pending'
    assert_equal 'pending', collect.dig('data','firewalls',0,'status')
  end
  def test_empty_firewalls_is_fact
    @net['firewalls']=[]
    assert_equal [], collect.dig('data','firewalls')
  end
  def test_unavailable_transport
    @adapter = ProductionProviders::Hetzner.new(transport: ->(*) { raise Timeout::Error })
    assert_equal 'env_unavailable', collect['status']
  end
  def test_invalid_ttl_never_echoes_untrusted_value
    ['SECRET-CANARY', {'token'=>@token}, nil, 0, 301].each do |ttl|
      result = @adapter.collect(target: @target, run_id: 'run-1', token: @token, trusted_binding: @binding, ttl_seconds: ttl)
      assert_equal 'error', result['status']
      assert_nil result['ttl_seconds']
      refute result.dig('scope','complete')
      refute_includes result.to_s, 'SECRET-CANARY'
      refute_includes result.to_s, @token
    end
    assert_empty @calls
  end
  def test_invalid_run_id_never_echoes_untrusted_value
    result = @adapter.collect(target: @target, run_id: {'secret'=>@token}, token: @token, trusted_binding: @binding)
    assert_equal 'error', result['status']
    assert_nil result['run_id']
    refute_includes result.to_s, @token
    assert_empty @calls
  end

end
