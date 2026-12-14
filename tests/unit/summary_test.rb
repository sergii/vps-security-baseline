# frozen_string_literal: true
require 'minitest/autorun'
require_relative '../../scripts/summarize'

class SummaryTest < Minitest::Test
  TODAY = Date.new(2026, 12, 14)
  SPEC = { profile: 'host', id: 'c1', layer: 'host', required: true, assertion_count: 1 }.freeze

  def result(status, **extra)
    { 'status' => status }.merge(extra.transform_keys(&:to_s))
  end

  def control(results, waiver = {})
    { 'id' => 'c1', 'results' => results, 'waiver_data' => waiver }
  end

  def report(*controls)
    { 'profiles' => [{ 'name' => 'host', 'controls' => controls }] }
  end

  def normalized(r, code, spec = SPEC, aliases: [])
    AuditSummary.normalize(report: r, expected: [spec], native_exit: code, as_of: TODAY, aliases: aliases)
  end

  def summary(r, code, spec = SPEC)
    AuditSummary.aggregate(normalized(r, code, spec), scope: 'host-only')
  end

  def test_pass
    s = summary(report(control([result('passed')])), 0)
    assert_equal 0, s[:exit_code]
    assert s[:complete]
    assert_equal 'host-only', s[:scope]
  end

  def test_failure
    assert_equal 2, summary(report(control([result('failed')])), 100)[:exit_code]
  end

  def test_exception
    assert_equal 1, summary(report(control([result('failed', exception: 'RuntimeError')])), 100)[:exit_code]
  end

  def test_unknown_skip
    assert_equal 1, summary(report(control([result('skipped', skip_message: 'N/A: untrusted')])), 101)[:exit_code]
  end

  def test_missing_and_duplicate_controls
    assert_equal 1, summary(report, 0)[:exit_code]
    c = control([result('passed')])
    assert_equal 1, summary(report(c, c), 0)[:exit_code]
  end

  def test_missing_and_malformed_reports
    [nil, {}, { 'profiles' => [nil] }].each { |r| assert_equal 1, summary(r, 1)[:exit_code] }
  end

  def test_assertion_coverage
    assert_equal 1, summary(report(control([])), 0)[:exit_code]
    assert_equal 1, summary(report(control([result('passed'), result('passed')])), 0)[:exit_code]
  end

  def test_same_count_wrong_assertion_rejected
    spec = SPEC.merge(assertion_labels: [['expected check']])
    assert_equal 1, summary(report(control([result('passed', code_desc: 'substituted check')])), 0, spec)[:exit_code]
    assert_equal 0, summary(report(control([result('passed', code_desc: 'expected check')])), 0, spec)[:exit_code]
  end

  def test_malformed_gate_failure_not_policy_violation
    spec = SPEC.merge(gate: :availability, assertion_count: 2)
    s = summary(report(control([result('failed')])), 100, spec)
    assert_equal 1, s[:exit_code]
    refute s[:confirmed_violation]
  end

  def test_native_process_failure_cannot_become_green
    assert_equal 1, summary(report(control([result('passed')])), 125)[:exit_code]
  end

  def test_waiver
    approved = { justification: 'approved', expiration_date: '2099-12-31' }
    w = approved.transform_keys(&:to_s).merge('run' => false, 'skipped_due_to_waiver' => true)
    r = report(control([result('skipped')], w))
    s = summary(r, 101, SPEC.merge(waiver: approved))
    assert_equal 0, s[:exit_code]
    assert_equal 1, s[:counts]['SKIPPED']
    assert_equal 0, s[:counts]['PASS']
    assert_equal 1, summary(r, 101)[:exit_code]
    assert_equal 1, summary(r, 101, SPEC.merge(waiver: approved.merge(justification: 'different')))[:exit_code]
  end

  def test_expired_waiver_cannot_skip
    approved = { justification: 'approved', expiration_date: '2000-01-01' }
    w = approved.transform_keys(&:to_s).merge('run' => false, 'skipped_due_to_waiver' => true)
    assert_equal 1, summary(report(control([result('skipped')], w)), 101, SPEC.merge(waiver: approved))[:exit_code]
    assert_equal 2, summary(report(control([result('failed')], w.merge('skipped_due_to_waiver' => false))), 100)[:exit_code]
  end

  def test_valid_waiver_cannot_erase_executed_fail
    w = { 'justification' => 'approved', 'expiration_date' => '2099-12-31', 'run' => true, 'skipped_due_to_waiver' => false }
    assert_equal 2, summary(report(control([result('failed')], w)), 100)[:exit_code]
  end

  def test_mixed_assertions_preserve_fail_and_error
    s = summary(report(control([result('failed'), result('failed', exception: 'Error')])), 100, SPEC.merge(assertion_count: 2))
    assert_equal 1, s[:exit_code]
    assert s[:confirmed_violation]
    assert_equal %w[FAIL ERROR], s[:findings].first[:assertions]
  end

  def test_metadata_alias
    r = report(control([result('passed')]))
    alias_control = control([])
    r['profiles'] << { 'name' => 'wrapper', 'controls' => [alias_control] }
    assert_equal ['PASS'], normalized(r, 0, SPEC, aliases: [['wrapper', 'c1']]).map { |f| f[:status] }
    assert_equal 1, summary(r, 0)[:exit_code]
    alias_control['results'] = [result('passed')]
    assert_includes normalized(r, 0, SPEC, aliases: [['wrapper', 'c1']]).map { |f| f[:status] }, 'ERROR'
  end

  def test_priority_and_complete
    finding = ->(s) { { status: s, required: true, assertions: [] } }
    %w[PASS FAIL MISSING_EVIDENCE ERROR].zip([0, 2, 3, 1]).each do |s, code|
      assert_equal code, AuditSummary.aggregate([finding.call(s)], scope: 'full')[:exit_code]
    end
    s = AuditSummary.aggregate(%w[FAIL MISSING_EVIDENCE].map(&finding), scope: 'full')
    assert_equal 2, s[:exit_code]
    refute s[:complete]
    s = AuditSummary.aggregate(%w[FAIL MISSING_EVIDENCE ERROR].map(&finding), scope: 'full')
    assert_equal 1, s[:exit_code]
    assert_equal 3, s[:findings].size
  end

  def test_raw_sensitive_messages_not_copied
    r = report(control([result('failed', message: 'SECRET_CANARY', code_desc: 'SECRET_CANARY')]))
    refute_includes JSON.generate(summary(r, 100)), 'SECRET_CANARY'
  end
end
