# frozen_string_literal: true
require 'json'
require_relative 'verify'

dir = ARGV.fetch(0)
report = JSON.parse(File.read(File.join(dir, 'devsec-ssh.json')))
code = Integer(File.read(File.join(dir, 'devsec-ssh.exit')))
PhaseA.require_true(code.zero?, "remote Cinc exit: #{code}")
expected = {
  'linux-baseline' => %w[os-01 os-03],
  'ssh-baseline' => %w[sshd-04 sshd-05],
  'phase-a-devsec-wrapper' => %w[phase-a-remote-identity]
}
profiles = report.fetch('profiles')
expected.each do |name, ids|
  matching = profiles.select { |p| p.fetch('name') == name }
  PhaseA.require_true(matching.size == 1, "expected one profile #{name}")
  executed = matching.first.fetch('controls').select { |c| !Array(c['results']).empty? }
  PhaseA.require_true(executed.map { |c| c.fetch('id') }.sort == ids.sort, "unexpected executed controls in #{name}: #{executed.map { |c| c['id'] }}")
  executed.each do |c|
    PhaseA.require_true(c.fetch('results').all? { |r| r['status'] == 'passed' && !r['exception'] }, "#{name}/#{c['id']} did not fully pass")
    puts "PASS #{name}/#{c['id']}"
  end
end
unexpected = profiles.reject { |p| expected.key?(p['name']) }.flat_map { |p| p.fetch('controls') }.select { |c| !Array(c['results']).empty? }
PhaseA.require_true(unexpected.empty?, 'unexpected executed dependency controls')
# The same wrapper must detect the known permission mutation without collateral failures.
mutation = JSON.parse(File.read(File.join(dir, 'insecure-permissions.json')))
mutation_code = Integer(File.read(File.join(dir, 'insecure-permissions.exit')))
PhaseA.require_true(mutation_code == 100, "expected native policy failure, got #{mutation_code}")
def executed_controls(report)
  report.fetch('profiles').flat_map do |p|
    p.fetch('controls').filter_map do |c|
      next if Array(c['results']).empty?
      [[p.fetch('name'), c.fetch('id')], c.fetch('results')]
    end
  end
end

baseline_records = executed_controls(report)
mutant_records = executed_controls(mutation)
PhaseA.require_true(mutant_records.map(&:first).sort == baseline_records.map(&:first).sort, 'mutation changed executed control coverage')
baseline = baseline_records.to_h
expected_failure = ['ssh-baseline', 'sshd-05']
expected_assertions = [
  'File /etc/ssh/sshd_config is expected not to be readable by group',
  'File /etc/ssh/sshd_config is expected not to be readable by other'
].sort
mutant_records.each do |id, results|
  PhaseA.require_true(results.map { |r| r.fetch('code_desc') }.sort == baseline.fetch(id).map { |r| r.fetch('code_desc') }.sort, "mutation changed assertion coverage for #{id}")
  PhaseA.require_true(results.none? { |r| r['exception'] || !%w[passed failed].include?(r['status']) }, "unexpected execution error or skip in #{id}")
  failures = results.select { |r| r['status'] == 'failed' }.map { |r| r.fetch('code_desc') }.sort
  PhaseA.require_true(failures == (id == expected_failure ? expected_assertions : []), "unexpected mutation results for #{id}: #{failures}")
end
puts 'PASS insecure-permissions: exactly sshd-05 failed (two expected assertions)'

bad = Integer(File.read(File.join(dir, 'wrong-host-key.exit')))
PhaseA.require_true(bad != 0, 'wrong SSH host key unexpectedly accepted')
log = File.read(File.join(dir, 'wrong-host-key.log'))
PhaseA.require_true(log.match?(/host.?key.*(mismatch|does not match|verification failed|not match|unknown|not found|not verified)|HostKeyMismatch|HostKeyUnknown|fingerprint.*(mismatch|does not match)/i), 'negative SSH test did not demonstrate host key rejection')
bad_report = File.join(dir, 'wrong-host-key.json')
if File.file?(bad_report) && File.size?(bad_report)
  rejected = JSON.parse(File.read(bad_report))
  PhaseA.require_true(PhaseA.controls(rejected).none? { |c| Array(c['results']).any? { |r| r['status'] == 'passed' } }, 'wrong host key produced passing controls')
end
puts 'PASS wrong-host-key rejected'
