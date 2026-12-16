# frozen_string_literal: true
require 'minitest/autorun'
require 'tmpdir'
require_relative '../../scripts/production_host_binding'
require_relative '../../scripts/production_runner'

class ProductionHostBindingTest < Minitest::Test
  B = ProductionHostBinding
  def setup
    @config = { 'targets' => { 'web-01' => { 'ssh' => { 'host' => 'fixture.invalid'.dup, 'port' => 2222, 'user' => 'audit', 'host_key_fingerprint' => 'SHA256:' + 'a' * 43 } } } }
    @descriptor = B.descriptor(config: @config, target_id: 'web-01', run_id: '1' * 24)
    @execution = { state: 'exited', cleanup_confirmed: true, native_exit: 0 }
  end

  def report(d = @descriptor)
    { 'profiles' => [{ 'name' => B::PROFILE, 'controls' => [{ 'id' => B::CONTROL,
      'results' => [{ 'status' => 'passed', 'code_desc' => "SSH run binding observed #{d.fetch('challenge')}" }] }] }] }
  end

  def receipt(raw = JSON.generate(report), d: @descriptor, execution: @execution)
    B.receipt(descriptor: d, report: raw, execution: execution)
  end

  def test_bound_report_receipt
    raw = JSON.generate(report)
    result = receipt(raw)
    assert_equal @descriptor['challenge'], result['challenge']
    assert_equal Digest::SHA256.hexdigest(raw), result['report_sha256']
    assert_equal 'web-01', result['target_id']
    assert_equal 0, result['native_exit']
  end

  def test_fresh_challenge_even_for_same_run
    other = B.descriptor(config: @config, target_id: 'web-01', run_id: '1' * 24)
    refute_equal other['challenge'], @descriptor['challenge']
    assert_nil receipt(JSON.generate(report(other)))
  end

  def test_descriptor_changes_invalidate_report
    %w[run_id target_id host port user fingerprint nonce].each do |key|
      assert_nil receipt(d: @descriptor.merge(key => 'different')), key
    end
  end

  def test_descriptor_is_independent_of_mutable_config
    @config['targets']['web-01']['ssh']['host'].replace('other.invalid')
    assert_equal 'fixture.invalid', @descriptor['host']
    assert @descriptor.frozen?
    assert @descriptor['host'].frozen?
  end

  def test_missing_duplicate_or_failed_binding
    [[], [report['profiles'][0]['controls'][0]] * 2].each do |controls|
      raw = report
      raw['profiles'][0]['controls'] = controls
      assert_nil receipt(JSON.generate(raw))
    end
    %w[failed skipped].each do |status|
      raw = report
      raw['profiles'][0]['controls'][0]['results'][0]['status'] = status
      assert_nil receipt(JSON.generate(raw))
    end
  end

  def test_untrusted_report_variations
    raw = report
    raw['profiles'][0]['controls'][0]['results'][0]['exception'] = 'error'
    assert_nil receipt(JSON.generate(raw))
    raw = report
    raw['profiles'][0]['controls'][0]['waiver_data'] = { 'run' => false }
    assert_nil receipt(JSON.generate(raw))
    assert_nil receipt('{"profiles":[],"profiles":[]}')
    assert_nil receipt('x' * (B::MAX_BYTES + 1))
  end

  def test_unconfirmed_execution_rejected
    [{state: 'timeout_or_signal'}, {cleanup_confirmed: false}, {native_exit: 255}].each do |change|
      assert_nil receipt(execution: @execution.merge(change))
    end
  end

  def test_noncompliance_exit_can_bind
    assert_equal 100, receipt(execution: @execution.merge(native_exit: 100))['native_exit']
  end
  def test_stage_admits_only_current_challenge_and_retains_rejected_native_output
    request = { 'run_id' => @descriptor['run_id'], 'target_id' => 'web-01',
      'stage' => 'host', 'mode' => 'offline-fixture', 'ssh_binding' => @descriptor }.freeze
    valid = JSON.generate(report)
    other = B.descriptor(config: @config, target_id: 'web-01', run_id: '2' * 24)
    stale = JSON.generate(report(other))
    [[valid, 'admitted_fixture_report'], [stale, 'unbound_ssh_report']].each do |raw, expected|
      Dir.mktmpdir do |directory|
        Dir.mkdir(File.join(directory, 'raw'), 0o700)
        executor = ->(r) { { report: raw, native_exit: 0, execution: @execution,
          binding: ProductionRunner.fixture_binding(r, raw, 0) } }
        assert_equal expected, ProductionRunner.execute_stage(directory, request, executor)
        assert_equal raw, File.read(File.join(directory, 'raw/host/report.json'))
        assert_equal expected == 'admitted_fixture_report', File.exist?(File.join(directory, 'host.json'))
        assert_equal expected == 'admitted_fixture_report', File.exist?(File.join(directory, 'raw/host/ssh-binding.json'))
      end
    end
  end
  def test_stage_rejects_descriptor_for_another_target_or_run
    raw = JSON.generate(report)
    { 'run_id' => '2' * 24, 'target_id' => 'other' }.each do |key, value|
      request = { 'run_id' => @descriptor['run_id'], 'target_id' => 'web-01',
        'stage' => 'host', 'mode' => 'offline-fixture', 'ssh_binding' => @descriptor }.merge(key => value).freeze
      Dir.mktmpdir do |directory|
        Dir.mkdir(File.join(directory, 'raw'), 0o700)
        executor = ->(r) { { report: raw, native_exit: 0, execution: @execution,
          binding: ProductionRunner.fixture_binding(r, raw, 0) } }
        assert_equal 'unbound_ssh_report', ProductionRunner.execute_stage(directory, request, executor)
        refute File.exist?(File.join(directory, 'host.json'))
      end
    end
  end
end
