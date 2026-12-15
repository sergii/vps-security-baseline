# frozen_string_literal: true
require 'fileutils'
require 'tmpdir'
require_relative '../../../scripts/audit_run'
require_relative 'identity-cases'

module IdentityReports
  module_function

  PROFILE = 'vps-bound-host'
  INVENTORY = [
    { profile: PROFILE, id: 'native-instance-integrity', layer: 'identity', required: true, assertion_count: 1,
      assertion_labels: [['authenticated remote instance matches the trusted descriptor']], gate: :integrity },
    { profile: PROFILE, id: 'native-ssh-mode-policy', layer: 'host', required: true, assertion_count: 1,
      assertion_labels: [['remote SSH configuration mode is owner-only']], requires: [[PROFILE, 'native-instance-integrity']] }
  ].freeze

  def seal(dir)
    descriptor = IdentityCases.read(dir, 'descriptor.json')
    evidence = IdentityCases.read(dir, 'ssh.json')
    raw = AuditRun.bounded_read(File.join(dir, 'host.json'), AuditRun::MAX_REPORT_BYTES)
    native = Integer(AuditRun.bounded_read(File.join(dir, 'host.exit'), 32))
    receipt = ReportBinding.receipt(descriptor: descriptor, stage: 'host', evidence: evidence,
      report_sha256: Digest::SHA256.hexdigest(raw), native_exit: native)
    IdentityCases.write(dir, 'host.binding.json', receipt)
  end

  def verify(root, output)
    cases = {
      'bound-healthy' => ['a', 0, %w[PASS PASS]],
      'bound-violation' => ['b', 2, %w[PASS FAIL]],
      'swapped-report' => ['a', 1, %w[ERROR ERROR]],
      'swapped-bundle' => ['a', 1, %w[ERROR ERROR]],
      'missing-binding' => ['b', 3, %w[MISSING_EVIDENCE MISSING_EVIDENCE]],
      'stale-binding' => ['b', 3, %w[MISSING_EVIDENCE MISSING_EVIDENCE]],
      'wrong-run-binding' => ['b', 3, %w[MISSING_EVIDENCE MISSING_EVIDENCE]],
      'modified-report' => ['a', 1, %w[ERROR ERROR]],
      'wrong-native-exit' => ['b', 1, %w[ERROR ERROR]],
      'missing-native-exit' => ['b', 1, %w[PASS FAIL]],
      'wrong-instance-in-report' => ['a', 1, %w[ERROR ERROR]]
    }
    cases.each do |name, (variant, code, statuses)|
      Dir.mktmpdir('bound-report-', root) do |dir|
        origin = File.join(root, variant)
        descriptor = IdentityCases.read(origin, 'descriptor.json')
        %w[host.json host.exit host.binding.json].each { |file| FileUtils.cp(File.join(origin, file), dir) }
        case name
        when 'swapped-report'
          FileUtils.cp(File.join(root, 'b', 'host.json'), dir)
        when 'swapped-bundle'
          %w[host.json host.exit host.binding.json].each { |file| FileUtils.cp(File.join(root, 'b', file), dir) }
        when 'missing-binding'
          File.unlink(File.join(dir, 'host.binding.json'))
        when 'stale-binding', 'wrong-run-binding'
          receipt = IdentityCases.read(dir, 'host.binding.json')
          if name == 'stale-binding'
            receipt['identity']['collected_at'] = (Time.now.utc - 3600).iso8601(6)
          else
            receipt['identity']['run_id'] = 'previous-run'
          end
          IdentityCases.write(dir, 'host.binding.json', receipt)
        when 'modified-report'
          File.open(File.join(dir, 'host.json'), 'a') { |file| file.write("\n") }
        when 'wrong-native-exit'
          File.write(File.join(dir, 'host.exit'), "0\n")
        when 'missing-native-exit'
          File.unlink(File.join(dir, 'host.exit'))
        when 'wrong-instance-in-report'
          # A real remote audit using the other target's expected marker.
          %w[host.json host.exit host.binding.json].each { |file| FileUtils.cp(File.join(root, 'wrong-instance', file), dir) }
        end
        spec = { name: 'host', inventory: INVENTORY, binding_descriptor: descriptor }
        run = { mode: 'fixture', scope: 'bound-native-ssh-lab', as_of: Date.today.iso8601, id: descriptor.fetch('run_id') }
        result = AuditRun.finalize(directory: dir, run: run, stages: [spec])
        actual = result[:findings].select { |finding| finding[:profile] == PROFILE }.map { |finding| finding[:status] }
        raise "#{name}: #{actual.inspect}, exit #{result[:exit_code]}" unless actual == statuses && result[:exit_code] == code &&
          result[:confirmed_violation] == statuses.include?('FAIL') && !result[:full_compliance]
        IdentityCases.write(output, "#{name}.summary.json", result)
        puts "PASS #{name}: exact bound report outcomes, canonical exit #{code}"
      end
    end
  end
end

if $PROGRAM_NAME == __FILE__
  mode, dir, output = ARGV
  case mode
  when 'seal' then IdentityReports.seal(dir)
  when 'verify' then IdentityReports.verify(dir, output)
  else abort 'unknown report binding operation'
  end
end
