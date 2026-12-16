# frozen_string_literal: true
require 'base64'
require 'digest'
require 'minitest/mock'
require_relative '../../../scripts/production_host_audit'

# Fixture-only network substitution at the preparation boundary. The internal
# coordinator still loads the real YAML, creates its own challenge, executes
# the pinned Cinc container, reads its native report and finalizes the summary.
work, artifacts, prefix, scenario = ARGV
abort 'fixture only' unless [3, 4].include?(ARGV.size) && prefix&.match?(/\Avps-c2-[a-z0-9]+\z/) && [nil, 'alternate-port'].include?(scenario)
port = scenario == 'alternate-port' ? 2222 : 22
root = Dir.mktmpdir('production-coordinator.', work)
bad = %w[ssh-password-policy ssh-root-policy ssh-mode-policy apt-periodic-policy postgres-port-policy redis-port-policy firewall-default-policy postgres-config-policy redis-config-policy]
prepare = ProductionHostTransport.method(:prepare)

cases = [['hardened', 'hardened', 'hardened', 0], ['noncompliant', 'noncompliant', 'noncompliant', 2],
 ['hardened', 'noncompliant', 'hardened', 1], ['hardened', 'hardened', 'noncompliant', 1]]
cases.reject! { |entry| entry.first == 'noncompliant' } if scenario == 'alternate-port'
cases.each do |variant, known_variant, key_variant, expected|
  known = File.join(work, known_variant, 'known_hosts')
  key = File.join(work, key_variant, 'client')
  blob = Base64.strict_decode64(File.read(known).split.fetch(2))
  fingerprint = 'SHA256:' + Base64.strict_encode64(Digest::SHA256.digest(blob)).delete_suffix('=')
  contexts = YAML.safe_load_file(File.join(work, variant, 'inputs.yml')).fetch('ssh_contexts')
  inventory = { 'schema_version' => 1, 'targets' => { 'production' => {
    'provider' => 'hetzner', 'policy' => 'strict',
    'ssh' => { 'host' => 'phase-c-target', 'port' => port, 'user' => 'audit', 'host_key_fingerprint' => fingerprint },
    'cloud' => { 'project_id' => 1, 'server_id' => 2, 'public_ipv4' => '192.0.2.20',
      'public_ipv6' => nil, 'public_ipv6_prefix' => nil } } } }
  policies = { 'schema_version' => 1, 'policies' => { 'strict' => {
    'ssh_contexts' => contexts, 'allowed_public_tcp_ports' => [port] } } }
  case_dir = Dir.mktmpdir('case.', root)
  inventory_path = File.join(case_dir, 'inventory.yml')
  policy_path = File.join(case_dir, 'policy.yml')
  ProductionHostAudit.write(inventory_path, YAML.dump(inventory))
  ProductionHostAudit.write(policy_path, YAML.dump(policies))
  network = "#{prefix}-#{variant}"
  abort 'fixture network not isolated' unless IO.popen(['docker', 'network', 'inspect', '--format', '{{.Internal}}', network], &:read).strip == 'true' && $?.success?
  before = File.join(case_dir, 'before')
  after = File.join(case_dir, 'after')
  abort 'snapshot failed' unless system('docker', 'exec', network, '/opt/lab-snapshot.sh', out: before)
  result = ProductionHostTransport.stub(:prepare, lambda { |**args|
    candidate = prepare.call(**args)
    argv = candidate.fetch(:argv).dup
    index = argv.index('--network')
    abort 'unexpected transport network' unless index && argv[index + 1] == 'bridge'
    argv[index + 1] = network
    candidate.merge(argv: argv)
  }) do
    ProductionHostAudit.run(inventory_path: inventory_path, policy_path: policy_path,
      target_id: 'production', artifacts_root: artifacts, private_key: key, known_hosts: known)
  end
  summary = result.fetch(:summary)
  abort 'scope or exit mismatch' unless result[:exit_code] == expected && summary[:scope] == 'host' && summary[:full_compliance] == false
  abort 'summary not persisted' unless JSON.parse(File.read(File.join(result[:directory], 'summary.json'))) == JSON.parse(JSON.generate(summary))
  abort 'snapshot failed' unless system('docker', 'exec', network, '/opt/lab-snapshot.sh', out: after)
  abort 'scoped fixture state changed' unless FileUtils.compare_file(before, after)
  if expected == 1
    abort 'untrusted run admitted' if summary[:findings].any? { |f| %w[PASS FAIL].include?(f[:status]) }
    abort 'unexpected receipt' if File.exist?(File.join(result[:directory], 'raw/ssh-binding.json'))
  else
    wanted = ProductionHostInventory.specs.to_h { |s| [s[:id], expected == 2 && bad.include?(s[:id]) ? 'FAIL' : 'PASS'] }
    wanted[ProductionHostBinding::CONTROL] = 'PASS'
    abort 'host controls mismatch' unless summary[:findings].to_h { |f| [f[:id], f[:status]] } == wanted
    receipt = JSON.parse(File.read(File.join(result[:directory], 'raw/ssh-binding.json')))
    abort 'receipt digest or run mismatch' unless receipt['run_id'] == summary[:run][:id] &&
      receipt['report_sha256'] == Digest::SHA256.file(File.join(result[:directory], 'host.json')).hexdigest
  end
  abort 'transport work directory retained' unless Dir.glob(File.join(result[:directory], 'host-transport.*')).empty?
  puts "PASS internal host coordinator port=#{port} #{variant}/#{known_variant}/#{key_variant}: canonical exit #{expected}, unchanged scoped state"
end
