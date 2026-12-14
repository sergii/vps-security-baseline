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
