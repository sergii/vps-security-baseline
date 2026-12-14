# frozen_string_literal: true
require 'json'

module PhaseA
  class VerificationError < StandardError; end

  module_function

  def require_true(condition, message)
    raise VerificationError, message unless condition
  end

  def controls(report)
    profiles = report.fetch('profiles')
    require_true(profiles.is_a?(Array) && !profiles.empty?, 'no profiles in native report')
    profiles.flat_map { |p| p.fetch('controls') }
  end

  def control(report, id)
    matches = controls(report).select { |c| c.fetch('id') == id }
    require_true(matches.size == 1, "#{id}: expected exactly one control")
    matches.first
  end

  def statuses(report, id)
    results = control(report, id).fetch('results')
    require_true(results.is_a?(Array) && !results.empty?, "#{id}: no native results")
    results.map { |r| r.fetch('status') }.uniq.sort
  end

  def expect(report, id, expected)
    observed = statuses(report, id)
    require_true(observed == expected.sort, "#{id}: expected #{expected}, observed #{observed}")
  end

  def verify_case(name, report, code, marker_present: false)
    id = "phase-a-#{name}"
    case name
    when 'pass', 'resources'
      expect(report, id, ['passed'])
      require_true(code.zero?, "#{name}: expected exit 0, got #{code}")
    when 'fail', 'expired-waiver'
      expect(report, id, ['failed'])
      require_true([100, 101].include?(code), "#{name}: unexpected exit #{code}")
    when 'skip'
      expect(report, id, ['skipped'])
      require_true(code != 0, 'unknown skip was reported as process success')
    when 'exception'
      c = control(report, id)
      results = c.fetch('results')
      require_true(!results.empty? && results.any? { |r| r['exception'] || r['status'] != 'passed' }, 'exception has no adverse native result')
      require_true(code != 0, 'exception was reported as process success')
    when 'waiver-no-run'
      expect(report, id, ['skipped'])
      waiver = control(report, id)['waiver_data']
      require_true(waiver.is_a?(Hash) && !waiver['justification'].to_s.empty? && !waiver['expiration_date'].to_s.empty?, 'waiver metadata missing')
      require_true(!marker_present, 'waived control body executed despite run:false')
    when 'wrapper'
      expect(report, id, ['passed'])
      # Native JSON repeats inherited control metadata in the wrapper with no results.
      # Require exactly one executed instance in the dependency's own profile.
      included_id = 'phase-a-dependency-included'
      dependency = report.fetch('profiles').select { |p| p['name'] == 'phase-a-dependency' }
      require_true(dependency.size == 1, 'expected exactly one dependency profile')
      actual = dependency.first.fetch('controls').select { |c| c.fetch('id') == included_id }
      require_true(actual.size == 1, 'expected exactly one selected dependency control')
      require_true(statuses({'profiles' => dependency}, included_id) == ['passed'], 'selected dependency control did not pass')
      other = report.fetch('profiles').reject { |p| p.equal?(dependency.first) }
      aliases = other.flat_map { |p| p.fetch('controls').select { |c| c.fetch('id') == included_id }.map { |c| [p['name'], c] } }
      require_true(aliases.size <= 1 && aliases.all? { |name, c| name == 'phase-a-wrapper' && c['results'] == [] }, 'unexpected duplicate execution or metadata')
      excluded = controls(report).select { |c| c.fetch('id') == 'phase-a-dependency-excluded' }
      require_true(excluded.all? { |c| Array(c['results']).empty? }, 'excluded dependency control executed')
      require_true(code.zero?, "wrapper: expected exit 0, got #{code}")
    when 'waiver-run'
      c = control(report, id)
      waiver = c['waiver_data']
      require_true(waiver.is_a?(Hash) && !waiver['justification'].to_s.empty?, 'run:true waiver metadata missing')
      require_true(marker_present, 'run:true waived control did not execute')
      require_true((statuses(report, id) & %w[failed skipped]).any?, 'run:true hid the deliberately failing assertion')
    else
      raise VerificationError, "unknown case #{name}"
    end
  end
end

if $PROGRAM_NAME == __FILE__
  directory = ARGV.fetch(0)
  cases = %w[pass fail skip exception waiver-no-run waiver-run expired-waiver resources wrapper]
  observations = []
  cases.each do |name|
    row = { case: name }
    begin
      code = Integer(File.read(File.join(directory, "#{name}.exit")))
      report = JSON.parse(File.read(File.join(directory, "#{name}.json")))
      row[:exit_code] = code
      row[:statuses] = PhaseA.statuses(report, "phase-a-#{name}")
      PhaseA.verify_case(name, report, code, marker_present: File.exist?(File.join(directory, "#{name}.marker")))
      row[:acceptance] = 'PASS'
    rescue StandardError => e
      row[:acceptance] = 'FAIL'
      row[:reason] = "#{e.class}: #{e.message}"
    end
    observations << row
  end
  fail_code = observations.find { |row| row[:case] == 'fail' }[:exit_code]
  skip_code = observations.find { |row| row[:case] == 'skip' }[:exit_code]
  distinct_codes = [100, 101].sort == [fail_code, skip_code].compact.sort
  observations << { case: 'distinct-native-codes', fail_code: fail_code, skip_code: skip_code,
                    acceptance: distinct_codes ? 'PASS' : 'FAIL' }
  File.write(File.join(directory, 'acceptance.json'), JSON.pretty_generate(observations) + "\n")
  observations.each { |row| puts "#{row[:acceptance]} #{row[:case]} #{row[:reason]}" }
  exit(observations.all? { |row| row[:acceptance] == 'PASS' } ? 0 : 1)
end
