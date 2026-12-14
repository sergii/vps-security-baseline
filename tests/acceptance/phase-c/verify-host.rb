# frozen_string_literal: true
require_relative '../../../scripts/audit_run'

require_relative 'inventories'
PROFILE = PhaseCHostInventory::PROFILE
CONTROLS = PhaseCHostInventory::CONTROLS
inventory = PhaseCHostInventory.specs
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
