# frozen_string_literal: true
require_relative '../../../scripts/summarize'

require_relative 'inventories'
inventory = PhaseCDockerInventory.specs
dir = ARGV.fetch(0)
{ 'hardened' => [0, %w[PASS PASS PASS]], 'noncompliant' => [2, %w[PASS FAIL FAIL]], 'missing' => [1, %w[ERROR ERROR ERROR]] }.each do |name, (code, statuses)|
  native = Integer(File.read(File.join(dir, "#{name}.exit")))
  report = JSON.parse(File.read(File.join(dir, "#{name}.json")))
  findings = AuditSummary.normalize(report: report, expected: inventory, native_exit: native, as_of: Date.today)
  summary = AuditSummary.aggregate(findings, scope: 'fixture-engine-config')
  raise "#{name}: unexpected #{summary.inspect}" unless findings.map { |f| f[:status] } == statuses && summary[:exit_code] == code
  File.write(File.join(dir, "#{name}.summary.json"), JSON.pretty_generate(summary))
  puts "PASS Docker #{name}: exact outcomes; canonical exit #{code}"
end
