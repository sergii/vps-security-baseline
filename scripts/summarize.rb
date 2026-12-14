# frozen_string_literal: true

require 'date'
require 'json'

# Normalize native outcomes and approved gate dependencies; Cinc owns policy checks.
module AuditSummary
  STATUSES = %w[PASS FAIL SKIPPED NOT_APPLICABLE MISSING_EVIDENCE ERROR].freeze
  module_function

  def assertion_status(result, waiver_valid)
    return 'ERROR' unless result.is_a?(Hash)
    return 'ERROR' if result['exception'] || result['backtrace']

    case result['status']
    when 'passed' then 'PASS'
    when 'failed' then 'FAIL'
    when 'skipped' then waiver_valid ? 'SKIPPED' : 'ERROR'
    else 'ERROR'
    end
  end

  def valid_waiver?(control, expected, as_of)
    return false if expected[:gate] || expected[:requires] || expected[:applicability]
    w = control['waiver_data']
    approved = expected[:waiver]
    return false unless w.is_a?(Hash) && approved.is_a?(Hash)
    return false unless w['run'] == false && w['skipped_due_to_waiver'] == true
    return false unless w['justification'].is_a?(String) && !w['justification'].strip.empty?
    return false unless w['justification'] == approved[:justification] &&
                        w['expiration_date'] == approved[:expiration_date]
    return false unless w['expiration_date'].is_a?(String) && w['expiration_date'].match?(/\A\d{4}-\d{2}-\d{2}\z/)

    Date.iso8601(w['expiration_date']) > as_of
  rescue ArgumentError
    false
  end

  def finding(expected, status, reason, assertions = [])
    { id: expected.fetch(:id), profile: expected.fetch(:profile), layer: expected.fetch(:layer),
      required: expected.fetch(:required), status: status, reason: reason,
      assertions: assertions }
  end

  def normalize_control(control, expected, as_of)
    results = control['results']
    return finding(expected, 'ERROR', 'missing_assertions') unless results.is_a?(Array) && !results.empty?

    waived = valid_waiver?(control, expected, as_of) &&
             results.size == 1 && results.first.is_a?(Hash) &&
             results.first['status'] == 'skipped'
    assertions = results.map { |result| assertion_status(result, waived) }
    # A permitted waiver replaces the assertions with one native skip.
    coverage_ok = waived || results.size == expected.fetch(:assertion_count)
    if expected[:assertion_labels] && !waived && results.none? { |r| r.is_a?(Hash) && r['status'] == 'skipped' }
      actual_labels = results.map { |r| r.is_a?(Hash) ? r['code_desc'] : nil }
      coverage_ok &&= actual_labels.all? { |l| l.is_a?(String) } &&
        expected[:assertion_labels].any? { |labels| labels.sort == actual_labels.sort }
    end
    status = if !coverage_ok || assertions.include?('ERROR')
               'ERROR'
             elsif assertions.include?('FAIL')
               'FAIL'
             elsif waived && assertions == ['SKIPPED']
               'SKIPPED'
             elsif assertions.all? { |s| s == 'PASS' } &&
                   !(control['waiver_data'].is_a?(Hash) && control['waiver_data']['skipped_due_to_waiver'])
               'PASS'
             else
               'ERROR'
             end
    reason = !coverage_ok ? 'assertion_coverage_mismatch' : 'native_result'
    if expected[:gate] && assertions.include?('FAIL')
      # A gate failure is not a confirmed security-policy violation, even
      # when its assertion coverage is malformed.
      mapped = expected[:gate] == :availability && status == 'FAIL' ? 'MISSING_EVIDENCE' : 'ERROR'
      status = mapped
      assertions = assertions.map { |s| s == 'FAIL' ? mapped : s }
      reason = 'gate_failed'
    end
    finding(expected, status, reason, assertions)
  end

  # Expected inventory is trusted policy, not derived from the reporter.
  # Metadata aliases are explicit [profile, id] pairs and may never contain results.
  def normalize(report:, expected:, native_exit:, as_of:, aliases: [])
    raise ArgumentError, 'empty or duplicate inventory' if expected.empty? ||
      expected.map { |c| [c.fetch(:profile), c.fetch(:id)] }.uniq.size != expected.size

    records = Hash.new { |h, k| h[k] = [] }
    profiles = report.is_a?(Hash) ? report['profiles'] : nil
    begin
      raise ArgumentError unless profiles.is_a?(Array) && !profiles.empty?
      names = profiles.map { |p| p.fetch('name') }
      raise ArgumentError unless names.all? { |n| n.is_a?(String) } && names.uniq == names
      profiles.each do |profile|
        controls = profile.fetch('controls')
        raise ArgumentError unless controls.is_a?(Array)
        controls.each do |control|
          id = control.fetch('id')
          raise ArgumentError unless id.is_a?(String) && control['results'].is_a?(Array)
          records[[profile.fetch('name'), id]] << control
        end
      end
    rescue ArgumentError, KeyError, TypeError, NoMethodError
      return expected.map { |c| finding(c, 'ERROR', 'invalid_or_missing_report') }
    end

    findings = expected.map do |c|
      matches = records.delete([c.fetch(:profile), c.fetch(:id)]) || []
      if matches.size == 1
        normalize_control(matches.first, c, as_of)
      else
        finding(c, 'ERROR', matches.empty? ? 'missing_control' : 'duplicate_control')
      end
    end
    unexpected = records.any? do |key, controls|
      !aliases.include?(key) || controls.size != 1 || controls.first['results'] != []
    end
    # Resolve only declared dependencies, using real gate records and exact native skip markers.
    native_records = profiles.flat_map { |p| p.fetch('controls').map { |c| [[p.fetch('name'), c.fetch('id')], c] } }.group_by(&:first)
    resolve_dependencies!(findings, expected, native_records)
    # Exit codes validate the native process, not the mapped policy result.
    native_statuses = native_records.values.flatten(1).flat_map { |_, c| c.fetch('results') }.map { |r| r.is_a?(Hash) ? r['status'] : nil }
    native_consistent = !native_statuses.empty? && native_statuses.all? { |s| %w[passed failed skipped].include?(s) } &&
      native_exit == (native_statuses.include?('failed') ? 100 : native_statuses.include?('skipped') ? 101 : 0)
    if unexpected || !native_consistent
      findings << finding({ id: 'report-integrity', profile: 'audit', layer: 'execution', required: true },
                          'ERROR', unexpected ? 'unexpected_control' : 'native_exit_mismatch')
    end
    findings
  end

  def resolve_dependencies!(findings, expected, native_records)
    index = findings.to_h { |f| [[f[:profile], f[:id]], f] }
    specs = expected.to_h { |s| [[s[:profile], s[:id]], s] }
    resolved = {}
    visiting = {}
    resolve = lambda do |key|
      return if resolved[key]
      raise ArgumentError, 'dependency cycle' if visiting[key]
      visiting[key] = true
      spec = specs.fetch(key)
      current = index.fetch(key)
      deps = Array(spec[:requires])
      app = spec[:applicability]
      refs = deps + (app ? [app.fetch(:gate)] : [])
      refs.each do |ref|
        raise ArgumentError, 'unknown gate' unless specs.fetch(ref)[:gate]
        resolve.call(ref)
      end
      blockers = deps.filter_map do |ref|
        gate = index.fetch(ref)
        [ref, gate[:status]] unless gate[:status] == 'PASS'
      end
      if app
        gate_ref = app.fetch(:gate)
        gate = index.fetch(gate_ref)
        if gate[:status] != 'PASS'
          blockers << [gate_ref, 'ERROR']
        else
          gate_records = native_records.fetch(gate_ref, [])
          result = gate_records.size == 1 ? gate_records.first.last['results'] : []
          label = result.size == 1 && result.first.is_a?(Hash) ? result.first['code_desc'] : nil
          if label == app.fetch(:not_applicable)
            blockers << [gate_ref, 'NOT_APPLICABLE']
          elsif label != app.fetch(:applicable)
            blockers << [gate_ref, 'ERROR']
          end
        end
      end

      if blockers.any?
        records = native_records.fetch(key, [])
        results = records.size == 1 ? records.first.last['results'] : []
        result = results.size == 1 && results.first.is_a?(Hash) ? results.first : {}
        waiver = records.size == 1 ? records.first.last['waiver_data'] : nil
        matched = blockers.find { |ref, _| result['skip_message'] == "Skipped control due to only_if condition: GATE:#{ref.last}" }
        desired = if blockers.any? { |_, s| s == 'ERROR' }
                    'ERROR'
                  elsif blockers.any? { |_, s| s == 'MISSING_EVIDENCE' }
                    'MISSING_EVIDENCE'
                  elsif blockers.all? { |_, s| s == 'NOT_APPLICABLE' }
                    'NOT_APPLICABLE'
                  else
                    'ERROR'
                  end
        valid_skip = matched && matched.last == desired && result['status'] == 'skipped' &&
          !result['exception'] && !result['backtrace'] && (waiver.nil? || waiver == {})
        # A dependent assertion evaluated without valid evidence is not a proven violation.
        current[:status] = valid_skip ? desired : 'ERROR'
        current[:reason] = valid_skip ? 'blocked_by_verified_gate' : 'invalid_gate_dependency'
        current[:assertions] = [current[:status]]
      end
      visiting.delete(key)
      resolved[key] = true
    end
    specs.each_key { |key| resolve.call(key) }
  rescue ArgumentError, KeyError, TypeError, NoMethodError
    findings << finding({ id: 'gate-integrity', profile: 'audit', layer: 'execution', required: true },
                        'ERROR', 'invalid_gate_contract')
  end

  def aggregate(findings, scope:)
    raise ArgumentError, 'empty findings' if findings.empty?
    raise ArgumentError, 'invalid status' unless findings.all? { |f| STATUSES.include?(f.fetch(:status)) }

    counts = STATUSES.to_h { |s| [s, findings.count { |f| f[:status] == s }] }
    violation = findings.any? { |f| f[:status] == 'FAIL' || Array(f[:assertions]).include?('FAIL') }
    missing = findings.any? { |f| f[:required] && f[:status] == 'MISSING_EVIDENCE' }
    error = counts['ERROR'].positive?
    code = error ? 1 : violation ? 2 : missing ? 3 : 0
    { scope: scope, complete: !error && !missing, counts: counts, confirmed_violation: violation,
      verdict: %w[SUCCESS ERROR FAIL MISSING_EVIDENCE].fetch(code), exit_code: code, findings: findings }
  end
end
