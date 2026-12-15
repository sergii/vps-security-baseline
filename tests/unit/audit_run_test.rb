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
  def test_live_labels_cannot_elevate_partial_inventory
    Dir.mktmpdir do |dir|
      report(dir, 'host', 'passed', 0)
      result = AuditRun.finalize(directory: dir, run: { mode: 'live', scope: 'full', as_of: '2026-12-14' },
        stages: [spec('host')])
      assert_equal 0, result[:exit_code]
      refute result[:full_compliance]
    end
  end

  def test_missing_exit_keeps_confirmed_failure
    Dir.mktmpdir do |dir|
      report(dir, 'host', 'failed', 100)
      report(dir, 'evidence', 'passed', 0)
      File.unlink(File.join(dir, 'host.exit'))
      s = summary(dir)
      assert_equal 1, s[:exit_code]
      assert s[:confirmed_violation]
      assert_equal 1, s[:counts]['FAIL']
      assert_equal 'invalid_exit_artifact', s[:run][:stages].first[:state]
    end
  end

  def test_duplicate_report_is_error_not_pass
    Dir.mktmpdir do |dir|
      report(dir, 'host', 'passed', 0)
      report(dir, 'evidence', 'passed', 0)
      path = File.join(dir, 'host.json')
      File.write(path, File.read(path).sub('"status":"passed"', '"status":"failed","status":"passed"'))
      s = summary(dir)
      assert_equal 1, s[:exit_code]
      assert_equal 1, s[:counts]['PASS']
      assert_equal 'invalid_stage_artifact', s[:run][:stages].first[:state]
    end
  end

  def test_symlink_and_oversize_report_rejected
    Dir.mktmpdir do |dir|
      report(dir, 'host', 'passed', 0)
      report(dir, 'evidence', 'passed', 0)
      path = File.join(dir, 'host.json')
      File.unlink(path)
      File.symlink(File.join(dir, 'evidence.json'), path)
      assert_equal 1, summary(dir)[:exit_code]
      File.unlink(path)
      File.open(path, 'wb') { |file| file.truncate(AuditRun::MAX_REPORT_BYTES + 1) }
      assert_equal 1, summary(dir)[:exit_code]
    end
  end

  def test_foreign_temp_file_not_removed
    Dir.mktmpdir do |dir|
      temp = File.join(dir, '.summary.tmp')
      File.write(temp, 'other writer')
      assert_raises(Errno::EEXIST) { AuditRun.write(dir, {}) }
      assert_equal 'other writer', File.read(temp)
      refute File.exist?(File.join(dir, 'summary.json'))
    end
  end
end
