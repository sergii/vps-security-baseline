# frozen_string_literal: true
require 'json'
require 'open3'

cases = {
  'healthy' => [0, true, false], 'host-fail' => [2, true, true],
  'evidence-missing' => [3, false, false], 'host-unavailable' => [1, false, false],
  'evidence-unavailable' => [1, false, true], 'malformed-report' => [1, false, false],
  'mixed' => [2, false, true], 'host-only' => [0, true, false]
}
ids = []
cases.each do |scenario, (code, complete, violation)|
  stdout, stderr, status = Open3.capture3('bash', 'scripts/audit.sh', '--fixture', scenario)
  directory = stdout.lines.first.to_s.strip
  raise "#{scenario}: missing artifact directory: #{stderr}" unless File.directory?(directory)
  s = JSON.parse(File.read(File.join(directory, 'summary.json')))
  raise "#{scenario}: unexpected summary/exit #{s}" unless status.exitstatus == code &&
    s['exit_code'] == code && s['complete'] == complete && s['confirmed_violation'] == violation &&
    s['full_compliance'] == false && s.dig('run', 'mode') == 'fixture'
  stages = s.dig('run', 'stages')
  raise 'independent stage not attempted' unless stages.map { |x| x['name'] } == (scenario == 'host-only' ? ['host'] : %w[host evidence])
  if scenario == 'host-unavailable'
    raise 'evidence did not survive host error' unless s['findings'].any? { |f| f['id'] == 'network-listener-policy' && f['status'] == 'PASS' }
  elsif scenario == 'evidence-unavailable'
    raise 'host violation lost' unless s['findings'].any? { |f| f['profile'] == 'phase-a-fail' && f['status'] == 'FAIL' }
  elsif scenario == 'mixed'
    raise 'missing evidence hidden' unless s['counts']['MISSING_EVIDENCE'] == 2
  end
  ids << s.dig('run', 'id')
  puts "PASS #{scenario}: process exit #{code}, complete=#{complete}"
end
raise 'reused run ID' unless ids.uniq == ids
