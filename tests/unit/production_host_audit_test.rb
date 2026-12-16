# frozen_string_literal: true
require 'minitest/autorun'
require_relative '../../scripts/production_host_audit'

class ProductionHostAuditTest < Minitest::Test
  A = ProductionHostAudit
  B = ProductionHostBinding
  T = ProductionHostTransport
  E = ProductionHostExecution

  def setup
    @directory = Dir.mktmpdir
    @config = { 'targets' => { 'web-01' => { 'ssh' => { 'host' => 'fixture.invalid', 'port' => 22, 'user' => 'audit', 'host_key_fingerprint' => 'SHA256:' + 'a' * 43 } } } }
    @descriptor = B.descriptor(config: @config, target_id: 'web-01', run_id: '1' * 24)
    @work = Dir.mktmpdir('transport.', @directory)
    @reports = File.join(@work, 'reports')
    Dir.mkdir(@reports, 0o700)
    @report_path = File.join(@reports, 'host.json')
    @candidate = { directory: @work, reports: @reports }
    @execution = { native_exit: 0, state: 'exited', cleanup_confirmed: true }
  end

  def teardown = FileUtils.remove_entry(@directory)

  def report(challenge = @descriptor.fetch('challenge'))
    JSON.generate('profiles' => [{ 'name' => B::PROFILE, 'controls' => [{ 'id' => B::CONTROL,
      'results' => [{ 'status' => 'passed', 'code_desc' => "SSH run binding observed #{challenge}" }] }] }])
  end

  def collect(execution: @execution, preparation: nil)
    prepare = preparation || lambda do |**args|
      assert_equal @descriptor.fetch('challenge'), args.fetch(:binding_challenge)
      assert_equal A::CHECKOUT, args.fetch(:checkout)
      assert_equal 'web-01', args.fetch(:target_id)
      @candidate
    end
    T.stub(:prepare, prepare) do
      E.stub(:execute, execution) do
        A.collect(directory: @directory, config: @config, target_id: 'web-01', descriptor: @descriptor,
          private_key: 'explicit-key', known_hosts: 'explicit-known-hosts', timeout: 10)
      end
    end
  end

  def test_current_report_admitted_and_transport_removed
    File.write(@report_path, report)
    assert_equal 'admitted_ssh_report', collect
    assert_equal report, File.read(File.join(@directory, 'host.json'))
    assert_equal report, File.read(File.join(@directory, 'raw/host.json'))
    assert_equal "0\n", File.read(File.join(@directory, 'host.exit'))
    refute File.exist?(@work)
    assert_equal 0o600, File.stat(File.join(@directory, 'host.json')).mode & 0o777
  end

  def test_stale_report_preserved_but_not_admitted
    stale = report('2' * 64)
    File.write(@report_path, stale)
    assert_equal 'unbound_ssh_report', collect
    assert_equal stale, File.read(File.join(@directory, 'raw/host.json'))
    refute File.exist?(File.join(@directory, 'host.json'))
    refute File.exist?(@work)
  end

  def test_unconfirmed_cleanup_preserves_transport_and_rejects_report
    File.write(@report_path, report)
    assert_equal 'container_cleanup_unconfirmed', collect(execution: @execution.merge(cleanup_confirmed: false))
    assert File.exist?(@work)
    assert File.exist?(File.join(@directory, 'raw/host.json'))
    refute File.exist?(File.join(@directory, 'host.json'))
  end

  def test_timeout_does_not_admit_report
    File.write(@report_path, report)
    assert_equal 'unbound_ssh_report', collect(execution: @execution.merge(native_exit: nil, state: 'timeout_or_signal'))
    refute File.exist?(File.join(@directory, 'host.json'))
    refute File.exist?(@work)
  end

  def test_transport_preparation_failure_is_sanitized
    assert_equal 'execution_error', collect(preparation: ->(**) { raise 'SECRET-CANARY' })
    assert_empty Dir.children(File.join(@directory, 'raw'))
  end

  def test_symlink_and_fifo_report_rejected
    File.symlink('/etc/passwd', @report_path)
    assert_nil A.read_report(@report_path)
    File.unlink(@report_path)
    File.mkfifo(@report_path, 0o600)
    assert_nil A.read_report(@report_path)
  end

  def test_oversized_report_rejected
    File.open(@report_path, 'w') { |f| f.truncate(B::MAX_BYTES + 1) }
    assert_nil A.read_report(@report_path)
  end

  def test_run_has_no_injected_executor_or_report_argument
    assert_equal %i[inventory_path policy_path target_id artifacts_root private_key known_hosts timeout], A.method(:run).parameters.map(&:last)
    assert_raises(ArgumentError) do
      A.run(inventory_path: 'missing', policy_path: 'missing', target_id: 'web-01',
        artifacts_root: @directory, private_key: 'key', known_hosts: 'known', fixture_executor: -> {})
    end
  end
end
