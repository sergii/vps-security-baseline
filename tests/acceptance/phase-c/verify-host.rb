# frozen_string_literal: true
require_relative '../../../scripts/audit_run'

PROFILE = 'vps-host'
CONTROLS = {
  'ssh-effective-gate' => ['effective SSH observation is authorized and complete', :integrity, nil],
  'ssh-password-policy' => ['SSH password policy disables password and keyboard interactive authentication', nil, 'ssh-effective-gate'],
  'ssh-root-policy' => ['SSH root policy disables root login', nil, 'ssh-effective-gate'],
  'ssh-mode-gate' => ['SSH mode observation is complete', :integrity, nil],
  'ssh-mode-policy' => ['SSH config mode policy restricts permissions to owner', nil, 'ssh-mode-gate'],
  'apt-gate' => ['APT observation is complete', :integrity, nil],
  'apt-periodic-policy' => ['APT periodic policy enables daily package list refresh and unattended upgrades', nil, 'apt-gate'],
  'listener-gate' => ['TCP listener observation is complete', :integrity, nil],
  'postgres-port-policy' => ['postgres-port-policy has no non-loopback TCP listener on the policy port', nil, 'listener-gate'],
  'redis-port-policy' => ['redis-port-policy has no non-loopback TCP listener on the policy port', nil, 'listener-gate'],
  'firewall-gate' => ['nftables observation is authorized and complete', :integrity, nil],
  'firewall-default-policy' => ['firewall input default policy has a drop base chain for both address families', nil, 'firewall-gate'],
  'postgres-config-gate' => ['postgres effective configuration observation is authorized and complete', :integrity, nil],
  'postgres-config-policy' => ['postgres effective binding policy restricts configured bind addresses to loopback', nil, 'postgres-config-gate'],
  'redis-config-gate' => ['redis effective configuration observation is authorized and complete', :integrity, nil],
  'redis-config-policy' => ['redis effective binding policy restricts configured bind addresses to loopback', nil, 'redis-config-gate']
}.freeze
inventory = CONTROLS.map do |id, (label, gate, dependency)|
  spec = { profile: PROFILE, id: id, layer: 'host', required: true, assertion_count: 1, assertion_labels: [[label]] }
  spec[:gate] = gate if gate
  spec[:requires] = [[PROFILE, dependency]] if dependency
  spec
end
dir = ARGV.fetch(0)
cases = {
  'hardened' => [0, {}],
  'noncompliant' => [2, %w[ssh-password-policy ssh-root-policy ssh-mode-policy apt-periodic-policy postgres-port-policy redis-port-policy firewall-default-policy postgres-config-policy redis-config-policy].to_h { |id| [id, 'FAIL'] }],
  'denied' => [1, %w[ssh-effective-gate ssh-password-policy ssh-root-policy firewall-gate firewall-default-policy postgres-config-gate postgres-config-policy redis-config-gate redis-config-policy].to_h { |id| [id, 'ERROR'] }],
  'outage' => [1, CONTROLS.keys.to_h { |id| [id, 'ERROR'] }]
}
cases.each do |name, (code, differences)|
  report = File.join(dir, "#{name}.json")
  native = Integer(File.read(File.join(dir, "#{name}.exit")))
  raw = File.file?(report) ? JSON.parse(File.read(report)) : nil
  findings = AuditSummary.normalize(report: raw, expected: inventory, native_exit: native, as_of: Date.today)
  summary = AuditSummary.aggregate(findings, scope: 'host-container-limited')
  expected = inventory.to_h { |i| [i[:id], differences.fetch(i[:id], 'PASS')] }
  actual = findings.select { |i| i[:profile] == PROFILE }.to_h { |i| [i[:id], i[:status]] }
  raise "#{name}: unexpected #{actual.inspect}, code #{summary[:exit_code]}, native #{native}" unless actual == expected && summary[:exit_code] == code
  raise "#{name}: unexpected execution findings" unless name == 'outage' || findings.size == inventory.size
  if name == 'outage'
    abort 'outage unexpectedly passed' if native.zero? || findings.any? { |i| i[:status] == 'PASS' }
    abort 'missing actual transport diagnostic' unless File.read(File.join(dir, 'outage.log')).match?(/Transport error|connection refused|connect.*failed|Socket::ResolutionError|Temporary failure in name resolution/i)
  end
  File.write(File.join(dir, "#{name}.summary.json"), JSON.pretty_generate(summary))
  puts "PASS #{name}: exact outcomes; canonical exit #{code}"
end
