# frozen_string_literal: true

require 'date'
require 'json'

# Phase B1: native outcome normalization only. Gate-dependent outcomes are added in B2.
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
    # Use observed native process codes as an integrity check, never as a compliance verdict.
    assertions = findings.flat_map { |f| f[:assertions] }
    native_consistent = case native_exit
                        when 0 then findings.all? { |f| f[:status] == 'PASS' }
                        when 100 then assertions.include?('FAIL') || assertions.include?('ERROR')
                        when 101 then findings.any? { |f| %w[SKIPPED ERROR].include?(f[:status]) }
                        else false
                        end
    if unexpected || !native_consistent
      findings << finding({ id: 'report-integrity', profile: 'audit', layer: 'execution', required: true },
                          'ERROR', unexpected ? 'unexpected_control' : 'native_exit_mismatch')
    end
    findings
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
