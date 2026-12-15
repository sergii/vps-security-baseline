# frozen_string_literal: true
require 'minitest/autorun'
require 'json'
require 'tmpdir'
require_relative '../../scripts/production_runner'

class ProductionRunnerTest < Minitest::Test
  def setup
    @root = Dir.mktmpdir
    @config = { 'targets' => { 'test' => { 'provider' => 'hetzner', 'policy' => 'test' } }, 'policies' => {} }
  end

  def teardown
    FileUtils.remove_entry(@root)
  end

  def report(failed: nil, omitted: nil, unexpected: false)
    controls = ProductionHostInventory.specs.reject { |spec| spec[:id] == omitted }.map do |spec|
      { 'id' => spec[:id], 'results' => [{ 'status' => spec[:id] == failed ? 'failed' : 'passed', 'code_desc' => spec.fetch(:assertion_labels).first.first }] }
    end
    controls << { 'id' => 'unknown', 'results' => [{ 'status' => 'passed' }] } if unexpected
    JSON.generate('profiles' => [{ 'name' => 'vps-host', 'controls' => controls }])
  end

  def executor(report: self.report, code: 0, alter: nil)
    lambda do |request|
      binding = ProductionRunner.fixture_binding(request, report, code)
      binding = alter.call(binding) if alter
      { report: report, native_exit: code, binding: binding }
    end
  end

  def execute(scope: 'host', mode: 'offline-fixture', fixture_executor: executor)
    ProductionRunner.run(config: @config, target_id: 'test', scope: scope, artifacts_root: @root,
                         fixture_executor: fixture_executor, mode: mode)
  end

  def test_complete_synthetic_host_report
    r = execute
    assert_equal 0, r[:exit_code]
    assert_equal 16, r[:summary][:counts]['PASS']
    assert_equal 'fixture-host', r[:summary][:scope]
    assert_equal false, r[:summary][:full_compliance]
    assert_equal 'offline-fixture', r[:summary][:run][:execution_mode]
    assert_equal 'admitted_fixture_report', r[:summary][:run][:stage_admission]['host']
    assert_equal JSON.parse(JSON.generate(r[:summary])), JSON.parse(File.read(File.join(r[:directory], 'summary.json')))
    assert_equal 0o600, File.stat(File.join(r[:directory], 'summary.json')).mode & 0o777
    assert_equal 0o700, File.stat(r[:directory]).mode & 0o777
  end

  def test_confirmed_fixture_violation
    r = execute(fixture_executor: executor(report: report(failed: 'ssh-root-policy'), code: 100))
    assert_equal 2, r[:exit_code]
    assert r[:summary][:confirmed_violation]
  end

  def test_full_scope_retains_host_but_refuses_missing_stages
    r = execute(scope: 'full', fixture_executor: executor(report: report(failed: 'ssh-root-policy'), code: 100))
    assert_equal 1, r[:exit_code]
    assert_equal false, r[:summary][:full_compliance]
    assert r[:summary][:confirmed_violation]
    assert_equal %w[host docker provider network], r[:summary][:run][:stages].map { |s| s[:name] }
    %w[docker provider network].each do |stage|
      assert_equal 'not_implemented', r[:summary][:run][:stage_admission][stage]
      assert r[:summary][:findings].any? { |f| f[:id] == "#{stage}-production-coverage" && f[:status] == 'ERROR' }
    end
  end

  def test_wrong_run_binding_cannot_claim_violation
    r = execute(fixture_executor: executor(report: report(failed: 'ssh-root-policy'), code: 100, alter: ->(b) { b.merge('run_id' => 'old') }))
    assert_equal 1, r[:exit_code]
    refute r[:summary][:confirmed_violation]
    assert_equal 'unbound_fixture_report', r[:summary][:run][:stage_admission]['host']
    assert File.file?(File.join(r[:directory], 'raw/host/report.json'))
    assert_equal "100\n", File.read(File.join(r[:directory], 'raw/host/native.exit'))
    refute File.exist?(File.join(r[:directory], 'host.json'))
  end

  def test_wrong_target_stage_digest_exit_and_mode
    { 'target_id' => 'other', 'stage' => 'network', 'report_sha256' => '0' * 64, 'native_exit' => 100, 'mode' => 'live' }.each do |key, value|
      r = execute(fixture_executor: executor(alter: ->(b) { b.merge(key => value) }))
      assert_equal 1, r[:exit_code], key
      assert_equal 0, r[:summary][:counts]['PASS'], key
    end
  end

  def test_missing_control_and_unexpected_control
    [report(omitted: 'ssh-root-policy'), report(unexpected: true)].each do |raw|
      assert_equal 1, execute(fixture_executor: executor(report: raw))[:exit_code]
    end
  end

  def test_native_exit_inconsistent_with_report
    assert_equal 1, execute(fixture_executor: executor(code: 100))[:exit_code]
  end

  def test_native_process_error_preserved
    r = execute(fixture_executor: executor(code: 255))
    assert_equal 1, r[:exit_code]
    assert_equal 'native_process_error', r[:summary][:run][:stage_admission]['host']
    assert_equal "255\n", File.read(File.join(r[:directory], 'raw/host/native.exit'))
  end

  def test_malformed_report_fails_normalizer
    r = execute(fixture_executor: executor(report: '{broken'))
    assert_equal 1, r[:exit_code]
    assert_equal 'invalid_stage_artifact', r[:summary][:run][:stages].first[:state]
  end

  def test_exception_sanitized_and_other_stages_recorded
    r = execute(scope: 'full', fixture_executor: ->(_) { raise 'SECRET-CANARY' })
    assert_equal 1, r[:exit_code]
    assert_equal 'stage_execution_error', r[:summary][:run][:stage_admission]['host']
    refute_includes File.read(File.join(r[:directory], 'summary.json')), 'SECRET-CANARY'
    assert_equal 4, r[:summary][:run][:stages].size
  end

  def test_live_and_unknown_scope_refused_before_executor
    called = false
    fake = ->(_) { called = true }
    assert_raises(ArgumentError) { execute(mode: 'live', fixture_executor: fake) }
    assert_raises(ProductionConfig::Invalid) { execute(scope: 'all', fixture_executor: fake) }
    refute called
    assert_empty Dir.children(@root)
  end

  def test_insecure_artifacts_root_refused
    File.chmod(0o755, @root)
    assert_raises(ArgumentError) { execute }
    assert_empty Dir.children(@root)
  end

  def test_fresh_runs_and_no_stale_summary
    first = execute
    second = execute(fixture_executor: nil)
    refute_equal first[:directory], second[:directory]
    refute_equal first[:summary][:run][:id], second[:summary][:run][:id]
    assert_equal 1, second[:exit_code]
    assert_equal 0, first[:exit_code]
  end
end
