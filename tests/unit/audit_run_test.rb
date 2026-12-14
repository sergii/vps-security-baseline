# frozen_string_literal: true
require 'minitest/autorun'
require 'tmpdir'
require_relative '../../scripts/audit_run'

class AuditRunTest < Minitest::Test
  def spec(name)
    { name: name, inventory: [{ id: 'c1', profile: name, layer: name, required: true, assertion_count: 1 }] }
  end

  def report(dir, name, status, code)
    File.write(File.join(dir, "#{name}.json"), JSON.generate('profiles' => [
      { 'name' => name, 'controls' => [{ 'id' => 'c1', 'results' => [{ 'status' => status, 'message' => 'SECRET_CANARY' }] }] }]))
    File.write(File.join(dir, "#{name}.exit"), code.to_s)
  end

  def summary(dir, scope = 'synthetic-full')
    AuditRun.finalize(directory: dir, run: { scope: scope, as_of: '2026-12-14' }, stages: [spec('host'), spec('evidence')])
  end

  def test_missing_report_preserves_independent_failure
    Dir.mktmpdir do |dir|
      report(dir, 'host', 'failed', 100)
      File.write(File.join(dir, 'evidence.exit'), '1')
      s = summary(dir)
      assert_equal 1, s[:exit_code]
      assert s[:confirmed_violation]
      refute s[:complete]
      assert_equal 'missing_report', s[:run][:stages].last[:state]
      refute_includes JSON.generate(s), 'SECRET_CANARY'
    end
  end

  def test_invalid_json_preserves_other_stage
    Dir.mktmpdir do |dir|
      report(dir, 'host', 'passed', 0)
      File.write(File.join(dir, 'evidence.json'), '{broken')
      File.write(File.join(dir, 'evidence.exit'), '0')
      s = summary(dir)
      assert_equal 1, s[:exit_code]
      assert_equal 1, s[:counts]['PASS']
    end
  end

  def test_fixture_does_not_claim_full_compliance
    Dir.mktmpdir do |dir|
      %w[host evidence].each { |name| report(dir, name, 'passed', 0) }
      s = summary(dir)
      assert_equal 0, s[:exit_code]
      refute s[:full_compliance]
      AuditRun.write(dir, s)
      assert_raises(ArgumentError) { AuditRun.write(dir, s) }
      assert_equal 0, JSON.parse(File.read(File.join(dir, 'summary.json')))['exit_code']
    end
  end
end
