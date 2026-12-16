# frozen_string_literal: true
require 'base64'
require 'digest'
require 'open3'
require_relative '../../../scripts/production_host_audit'

# Reuse the C2 hardened target, on a separate internal IPv6-enabled network.
# Only the test Docker shim can select that network; the public CLI is unchanged.
checkout, work, artifacts, prefix = ARGV
abort 'fixture only' unless ARGV.size == 4 && prefix&.match?(/\Avps-c2-[a-z0-9]+\z/)
network = "#{prefix}-ipv6"
target = "#{prefix}-hardened"

def docker_json(*args)
  stdout, _stderr, status = Open3.capture3('docker', *args)
  abort 'fixture inspect failed' unless status.success?
  JSON.parse(stdout).fetch(0)
end

net = docker_json('network', 'inspect', network)
abort 'fixture IPv6 network not isolated' unless net['Internal'] == true && net['EnableIPv6'] == true &&
  net.fetch('Containers').values.map { |c| c.fetch('Name') } == [target]
fixture = docker_json('container', 'inspect', target)
abort 'fixture has published ports' unless (fixture.dig('HostConfig', 'PortBindings') || {}).empty?
address = fixture.fetch('NetworkSettings').fetch('Networks').fetch(network).fetch('GlobalIPv6Address')
abort 'fixture IPv6 address invalid' unless address.match?(/\A[0-9a-f:]+\z/) && IPAddr.new(address).ipv6? && IPAddr.new(address).to_i != 0
port = 2222
contexts = YAML.safe_load_file(File.join(work, 'hardened', 'inputs.yml')).fetch('ssh_contexts')
root = Dir.mktmpdir('production-ipv6.', work)
docker = ENV.fetch('PATH').split(File::PATH_SEPARATOR).map { |d| File.join(d, 'docker') }.find { |f| File.file?(f) && File.executable?(f) }
abort 'Docker executable unavailable' unless docker
shim = File.join(root, 'docker')
File.write(shim, <<~'SH')
  #!/usr/bin/env bash
  set -euo pipefail
  args=("$@")
  if [[ $1 == create ]]; then
    count=0
    for ((i=1; i < ${#args[@]}; i++)); do
      if [[ ${args[i]} == --network ]]; then
        ((count+=1))
        case "${args[i+1]-}" in
          bridge) args[i+1]=$BASELINE_FIXTURE_NETWORK; printf 'ipv6\n' >> "$BASELINE_FIXTURE_TRACE" ;;
          none) ;;
          *) exit 99 ;;
        esac
      fi
    done
    [[ $count == 1 ]] || exit 99
  fi
  exec "$BASELINE_REAL_DOCKER" "${args[@]}"
SH
File.chmod(0o700, shim)

[['hardened', 'hardened', 0], ['noncompliant', 'hardened', 1], ['hardened', 'noncompliant', 1]].each do |known_variant, key_variant, expected|
  case_dir = Dir.mktmpdir('case.', root)
  _, type, encoded = File.read(File.join(work, known_variant, 'known_hosts')).split
  fingerprint = 'SHA256:' + Base64.strict_encode64(Digest::SHA256.digest(Base64.strict_decode64(encoded))).delete_suffix('=')
  known = File.join(case_dir, 'known_hosts')
  ProductionHostAudit.write(known, "[#{address}]:#{port} #{type} #{encoded}\n")
  key = File.join(work, key_variant, 'client')
  inventory_path = File.join(case_dir, 'inventory.yml')
  policy_path = File.join(case_dir, 'policy.yml')
  inventory = { 'schema_version' => 1, 'targets' => { 'production' => {
    'provider' => 'hetzner', 'policy' => 'strict', 'ssh' => { 'host' => address, 'port' => port,
      'user' => 'audit', 'host_key_fingerprint' => fingerprint }, 'cloud' => { 'project_id' => 1,
      'server_id' => 2, 'public_ipv4' => '192.0.2.20', 'public_ipv6' => '2001:db8::20',
      'public_ipv6_prefix' => '2001:db8::/64' } } } }
  policies = { 'schema_version' => 1, 'policies' => { 'strict' => {
    'ssh_contexts' => contexts, 'allowed_public_tcp_ports' => [port] } } }
  ProductionHostAudit.write(inventory_path, YAML.dump(inventory))
  ProductionHostAudit.write(policy_path, YAML.dump(policies))
  before = File.join(case_dir, 'before')
  after = File.join(case_dir, 'after')
  trace = File.join(case_dir, 'network')
  abort 'snapshot failed' unless system('docker', 'exec', target, '/opt/lab-snapshot.sh', out: before)
  env = { 'PATH' => "#{root}:#{ENV.fetch('PATH')}", 'BASELINE_REAL_DOCKER' => File.realpath(docker),
          'BASELINE_FIXTURE_NETWORK' => network, 'BASELINE_FIXTURE_TRACE' => trace }
  stdout, stderr, status = Open3.capture3(env, 'bash', File.join(checkout, 'bin/baselinectl'), 'audit', 'production', '--scope', 'host',
    '--inventory', inventory_path, '--policy', policy_path, '--ssh-key', key, '--known-hosts', known, '--artifacts', artifacts)
  abort "IPv6 CLI exit mismatch: expected #{expected}, got #{status.exitstatus.inspect}" unless status.exitstatus == expected
  abort 'fixture network substitution missing' unless File.file?(trace) && File.read(trace) == "ipv6\n"
  summary_path = stdout.strip
  abort 'invalid IPv6 summary path' unless summary_path.start_with?(artifacts + '/') && summary_path.end_with?('/summary.json') &&
    File.file?(summary_path) && !File.symlink?(summary_path)
  summary = JSON.parse(File.read(summary_path))
  abort 'IPv6 scope or exit mismatch' unless summary['exit_code'] == expected && summary['scope'] == 'host' && summary['full_compliance'] == false
  abort 'unexpected diagnostics' unless stderr.empty?
  dir = File.dirname(summary_path)
  manifest = JSON.parse(File.read(File.join(dir, 'run.json')))
  abort 'wrong IPv6 endpoint in manifest' unless manifest.dig('binding', 'host') == address && manifest.dig('binding', 'port') == port
  if expected == 0
    wanted = ProductionHostInventory.specs.to_h { |s| [s[:id], 'PASS'] }
    wanted[ProductionHostBinding::CONTROL] = 'PASS'
    abort 'IPv6 controls mismatch' unless summary.fetch('findings').to_h { |f| [f['id'], f['status']] } == wanted
    receipt = JSON.parse(File.read(File.join(dir, 'raw/ssh-binding.json')))
    abort 'IPv6 report digest or run mismatch' unless receipt['report_sha256'] == Digest::SHA256.file(File.join(dir, 'host.json')).hexdigest &&
      receipt['run_id'] == summary.dig('run', 'id')
  else
    abort 'untrusted IPv6 report admitted' if summary.fetch('findings').any? { |f| %w[PASS FAIL].include?(f['status']) } ||
      File.exist?(File.join(dir, 'raw/ssh-binding.json'))
  end
  abort 'snapshot failed' unless system('docker', 'exec', target, '/opt/lab-snapshot.sh', out: after)
  abort 'IPv6 audit changed scoped fixture state' unless FileUtils.compare_file(before, after)
  puts "PASS public IPv6 host CLI #{known_variant}/#{key_variant}: canonical exit #{expected}, unchanged scoped state"
end
