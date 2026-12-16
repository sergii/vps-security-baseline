# frozen_string_literal: true
require 'tmpdir'
require 'fileutils'
require_relative '../../../scripts/production_provider_profile'
require_relative '../../../scripts/production_provider_inventory'
require_relative '../../../scripts/summarize'

# Synthetic evidence only; no provider API calls, real credentials or network.
root = File.realpath(File.join(__dir__, '../../..'))
image = File.read(File.join(root, 'runtime/cinc-image.txt')).strip
abort 'invalid runtime' unless image.match?(/\Acincproject\/auditor@sha256:[0-9a-f]{64}\z/) && Process.uid != 0
ids = ProductionProviderInventory.specs.map { |s| s.fetch(:id) }
pass = ids.to_h { |id| [id, 'PASS'] }
missing = pass.merge(ids.drop(1).to_h { |id| [id, 'MISSING_EVIDENCE'] })
error = ids.to_h { |id| [id, 'ERROR'] }
tcp = ids[3]
protocol = ids[4]
cases = {
  'healthy' => [0, pass], 'no-firewall' => [2, pass.merge(ids[2] => 'FAIL')],
  'second-firewall-violation' => [2, pass.merge(tcp => 'FAIL')],
  'range-gap' => [2, pass.merge(tcp => 'FAIL')], 'any-port' => [2, pass.merge(tcp => 'FAIL')],
  'restricted-source-violation' => [2, pass.merge(tcp => 'FAIL')],
  'udp-ingress' => [2, pass.merge(protocol => 'FAIL')],
  'missing-file' => [3, missing], 'missing-credentials' => [3, missing],
  'pending' => [3, missing], 'stale' => [3, missing],
  'wrong-target' => [1, error], 'malformed' => [1, error], 'invalid-policy' => [1, error]
}
target = { 'provider' => 'hetzner', 'cloud' => { 'server_id' => 42, 'public_ipv4' => '192.0.2.42',
  'public_ipv6' => '2001:db8::42', 'public_ipv6_prefix' => '2001:db8::/64' } }
rule = lambda do |port, sources = ['0.0.0.0/0', '::/0'], proto = 'tcp'|
  { 'direction' => 'in', 'protocol' => proto, 'port' => port, 'source_ips' => sources }
end
Dir.mktmpdir('provider-acceptance.') do |tmp|
  cases.each do |name, (expected_exit, expected)|
    input = Dir.mktmpdir('input.', tmp)
    output = Dir.mktmpdir('output.', tmp)
    now = Time.now.utc
    context = ProductionProviderEvidence.context(target: target, run_id: "fixture-#{name}", started_at: (now - 10).iso8601(6), max_ttl_seconds: 60)
    policy = { 'allowed_public_tcp_ports' => [80, 443, 444] }
    firewalls = [{ 'id' => 10, 'status' => 'applied', 'rules' => [rule.call('80'), rule.call('443-444'), rule.call(nil, ['::/0'], 'icmp'),
      { 'direction' => 'out', 'protocol' => 'udp', 'port' => '53', 'destination_ips' => ['0.0.0.0/0'] }] }]
    evidence = { 'schema_version' => 1, 'collector' => ProductionProviderEvidence::COLLECTOR, 'run_id' => context.fetch('run_id'),
      'collected_at' => now.iso8601(6), 'ttl_seconds' => 60, 'status' => 'ok', 'target_identity' => context.fetch('target_identity').dup,
      'scope' => { 'complete' => true, 'resource' => 'server-firewalls' }, 'data' => { 'firewalls' => firewalls } }
    case name
    when 'no-firewall' then firewalls.clear
    when 'second-firewall-violation' then firewalls << { 'id' => 11, 'status' => 'applied', 'rules' => [rule.call('5432')] }
    when 'range-gap' then firewalls.first['rules'] << rule.call('80-443')
    when 'any-port' then firewalls.first['rules'] << rule.call('any')
    when 'restricted-source-violation' then firewalls.first['rules'] << rule.call('5432', ['192.0.2.5/32'])
    when 'udp-ingress' then firewalls.first['rules'] << rule.call('443', ['::/0'], 'udp')
    when 'missing-credentials' then evidence.merge!('status' => 'missing_credentials', 'target_identity' => {}, 'data' => {}); evidence['scope']['complete'] = false
    when 'pending' then firewalls.first['status'] = 'pending'
    when 'stale' then evidence['collected_at'] = (now - 61).iso8601(6)
    when 'wrong-target' then evidence['target_identity']['provider_server_id'] = 43
    when 'invalid-policy' then policy['allowed_public_tcp_ports'] = [443, 443]
    end
    { 'context' => context, 'policy' => policy, 'provider' => evidence }.each do |key, value|
      next if key == 'provider' && name == 'missing-file'
      raw = key == 'provider' && name == 'malformed' ? '{"status":"ok","status":"error"}' : JSON.generate(value)
      File.write(File.join(input, "#{key}.json"), raw, perm: 0o600)
    end
    argv = ['docker', 'run', '--rm', '--pull=never', '--platform', 'linux/amd64', '--user', "#{Process.uid}:#{Process.gid}",
      '--network', 'none', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '-e', 'HOME=/tmp',
      '--mount', "type=bind,src=#{root},dst=/repo,readonly", '--mount', "type=bind,src=#{input},dst=/provider-input,readonly",
      '--mount', "type=bind,src=#{output},dst=/artifacts", image, 'exec', '/repo/profiles/provider-production',
      '--no-create-lockfile', '--reporter', 'json:/artifacts/provider.json']
    log = File.join(output, 'cinc.log')
    system(*argv, out: log, err: log)
    native = $?.exitstatus
    report_path = File.join(output, 'provider.json')
    unless File.file?(report_path)
      warn File.read(log, 4096)
      abort "#{name}: missing native report, exit #{native.inspect}"
    end
    report = AuditStrictJSON.parse(File.read(report_path))
    findings = AuditSummary.normalize(report: report, expected: ProductionProviderInventory.specs, native_exit: native, as_of: Date.today)
    summary = AuditSummary.aggregate(findings, scope: 'provider-fixture')
    actual = findings.to_h { |f| [f.fetch(:id), f.fetch(:status)] }
    unless summary[:exit_code] == expected_exit && actual == expected
      warn JSON.generate(actual)
      abort "#{name}: expected canonical #{expected_exit}, got #{summary[:exit_code]} (native #{native.inspect})"
    end
    puts "PASS provider #{name}: native #{native}, canonical #{expected_exit}, exact controls"
  end
end
