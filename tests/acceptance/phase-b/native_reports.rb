# frozen_string_literal: true
require_relative '../../../scripts/summarize'

directory = ARGV.fetch(0)
expected_status = {
  'pass' => ['PASS', 0], 'fail' => ['FAIL', 2], 'skip' => ['ERROR', 1],
  'exception' => ['ERROR', 1], 'waiver-no-run' => ['SKIPPED', 0],
  'waiver-run' => ['FAIL', 2], 'expired-waiver' => ['FAIL', 2],
  'resources' => ['PASS', 0], 'wrapper' => ['PASS', 0]
}
expected_status.each do |name, (status, exit_code)|
  profile = "phase-a-#{name}"
  expected = [{ profile: profile, id: profile, layer: 'host', required: true,
                assertion_count: name == 'resources' ? 5 : 1 }]
  aliases = []
  if name == 'waiver-no-run'
    expected.first[:waiver] = { justification: 'Synthetic Phase A fixture only', expiration_date: '2099-12-31' }
  elsif name == 'wrapper'
    expected << { profile: 'phase-a-dependency', id: 'phase-a-dependency-included',
                  layer: 'host', required: true, assertion_count: 1 }
    aliases << ['phase-a-wrapper', 'phase-a-dependency-included']
  end
  report = JSON.parse(File.read(File.join(directory, "#{name}.json")))
  code = Integer(File.read(File.join(directory, "#{name}.exit")))
  findings = AuditSummary.normalize(report: report, expected: expected, native_exit: code,
                                    as_of: Date.today, aliases: aliases)
  summary = AuditSummary.aggregate(findings, scope: 'synthetic-host')
  raise "#{name}: unexpected #{summary}" unless findings.size == expected.size &&
    findings.all? { |f| f[:status] == status } && summary[:exit_code] == exit_code
  puts "PASS #{name}: #{status}, canonical exit #{exit_code}"
end
