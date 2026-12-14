# frozen_string_literal: true
require 'minitest/autorun'
require_relative '../acceptance/phase-a/verify'

class PhaseACheckTest < Minitest::Test
  def report(name, statuses, waiver: nil)
    c = { 'id' => "phase-a-#{name}", 'results' => statuses.map { |s| { 'status' => s } } }
    c['waiver_data'] = waiver if waiver
    { 'profiles' => [{ 'controls' => [c] }] }
  end

  def test_pass
    PhaseA.verify_case('pass', report('pass', ['passed']), 0)
  end

  def test_false_green_rejected
    assert_raises(PhaseA::VerificationError) { PhaseA.verify_case('fail', report('fail', ['passed']), 0) }
  end

  def test_missing_control_rejected
    assert_raises(PhaseA::VerificationError) { PhaseA.verify_case('pass', report('other', ['passed']), 0) }
  end

  def test_duplicate_control_rejected
    r = report('pass', ['passed']); r['profiles'][0]['controls'] *= 2
    assert_raises(PhaseA::VerificationError) { PhaseA.verify_case('pass', r, 0) }
  end

  def test_empty_assertions_rejected
    assert_raises(PhaseA::VerificationError) { PhaseA.verify_case('pass', report('pass', []), 0) }
  end

  def test_unknown_skip_not_success
    assert_raises(PhaseA::VerificationError) { PhaseA.verify_case('skip', report('skip', ['skipped']), 0) }
  end

  def test_waiver_metadata_required
    assert_raises(PhaseA::VerificationError) { PhaseA.verify_case('waiver-no-run', report('waiver-no-run', ['skipped']), 101) }
  end

  def test_waiver_side_effect_rejected
    r = report('waiver-no-run', ['skipped'], waiver: { 'justification' => 'fixture', 'expiration_date' => '2099-12-31' })
    assert_raises(PhaseA::VerificationError) { PhaseA.verify_case('waiver-no-run', r, 101, marker_present: true) }
  end

  def test_waiver_run_requires_marker
    r = report('waiver-run', ['failed'], waiver: { 'justification' => 'fixture' })
    assert_raises(PhaseA::VerificationError) { PhaseA.verify_case('waiver-run', r, 100) }
  end

  def test_wrapper_requires_included_control
    r = report('wrapper', ['passed'])
    assert_raises(PhaseA::VerificationError) { PhaseA.verify_case('wrapper', r, 0) }
  end

  def test_wrapper_rejects_executed_exclusion
    r = report('wrapper', ['passed'])
    r['profiles'][0]['controls'] << { 'id' => 'phase-a-dependency-included', 'results' => [{ 'status' => 'passed' }] }
    r['profiles'][0]['controls'] << { 'id' => 'phase-a-dependency-excluded', 'results' => [{ 'status' => 'failed' }] }
    assert_raises(PhaseA::VerificationError) { PhaseA.verify_case('wrapper', r, 0) }
  end
  def native_wrapper_report
    { 'profiles' => [
      { 'name' => 'phase-a-wrapper', 'controls' => [
        { 'id' => 'phase-a-wrapper', 'results' => [{ 'status' => 'passed' }] },
        { 'id' => 'phase-a-dependency-included', 'results' => [] }
      ] },
      { 'name' => 'phase-a-dependency', 'controls' => [
        { 'id' => 'phase-a-dependency-included', 'results' => [{ 'status' => 'passed' }] }
      ] }
    ] }
  end

  def test_wrapper_metadata_alias_is_not_execution
    PhaseA.verify_case('wrapper', native_wrapper_report, 0)
  end

  def test_wrapper_duplicate_execution_rejected
    r = native_wrapper_report
    r['profiles'][0]['controls'][1]['results'] = [{ 'status' => 'passed' }]
    assert_raises(PhaseA::VerificationError) { PhaseA.verify_case('wrapper', r, 0) }
  end

  def test_wrapper_excluded_control_in_dependency_rejected
    r = native_wrapper_report
    r['profiles'][1]['controls'] << { 'id' => 'phase-a-dependency-excluded', 'results' => [{ 'status' => 'failed' }] }
    assert_raises(PhaseA::VerificationError) { PhaseA.verify_case('wrapper', r, 0) }
  end

end
