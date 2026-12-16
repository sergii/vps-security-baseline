# frozen_string_literal: true
require 'minitest/autorun'
require_relative '../../scripts/production_host_finalize'

class ProductionHostFinalizeTest < Minitest::Test
  F = ProductionHostFinalize
  B = ProductionHostBinding
  def setup
    @root = Dir.mktmpdir
    @reports = File.join(@root, 'reports')
    Dir.mkdir(@reports, 0o700)
    @id = '1' * 24
    config = { 'targets' => { 'web-01' => { 'ssh' => { 'host' => 'fixture.invalid', 'port' => 2222,
      'user' => 'audit', 'host_key_fingerprint' => 'SHA256:' + 'a' * 43 } } } }
    @descriptor = B.descriptor(config: config, target_id: 'web-01', run_id: @id)
    @manifest = { 'schema_version' => 1, 'scope' => 'host', 'policy' => 'strict',
      'started_at' => Time.now.utc.iso8601(6), 'binding' => @descriptor }
    @manifest_path = File.join(@root, 'run.json')
    @report_path = File.join(@reports, 'host.json')
    save_manifest
  end

  def teardown = FileUtils.remove_entry(@root)

  def save_manifest
    File.write(@manifest_path, JSON.generate(@manifest), perm: 0o600)
  end

  def report(challenge = @descriptor.fetch('challenge'))
    JSON.generate('profiles' => [{ 'name' => B::PROFILE, 'controls' => [{ 'id' => B::CONTROL,
      'results' => [{ 'status' => 'passed', 'code_desc' => "SSH run binding observed #{challenge}" }] }] }])
  end

  def admit(state = 'exited', code = '0', cleanup = 'yes')
    F.admit(directory: @root, descriptor: @descriptor, execution: F.execution(state, code, cleanup))
  end

  def test_manifest_matches_planner_and_expected_run
    assert_equal @manifest, F.manifest(@root, @id)
    assert_raises(ArgumentError) { F.manifest(@root, '2' * 24) }
  end

  def test_manifest_rejects_changed_binding
    @manifest['binding'] = @descriptor.merge('port' => 22)
    save_manifest
    assert_raises(ArgumentError) { F.manifest(@root, @id) }
  end

  def test_manifest_rejects_stale_and_future_package
    [-901, 60].each do |offset|
      @manifest['started_at'] = (Time.now.utc + offset).iso8601(6)
      save_manifest
      assert_raises(ArgumentError) { F.manifest(@root, @id) }
    end
  end

  def test_manifest_rejects_duplicate_fields_and_symlinks
    File.write(@manifest_path, '{"scope":"host","scope":"full"}')
    assert_raises(JSON::ParserError) { F.manifest(@root, @id) }
    File.rename(@manifest_path, @manifest_path + '.old')
    File.symlink(@manifest_path + '.old', @manifest_path)
    assert_raises(SystemCallError) { F.manifest(@root, @id) }
  end

  def test_execution_metadata_must_be_consistent
    assert_equal({state: 'exited', native_exit: 100, cleanup_confirmed: true}, F.execution('exited', '100', 'yes'))
    assert_equal({state: 'timeout_or_signal', native_exit: nil, cleanup_confirmed: true}, F.execution('timeout_or_signal', 'none', 'yes'))
    [%w[exited none yes], %w[exited 0 no], %w[cleanup_unconfirmed none yes], %w[timeout_or_signal 0 yes],
     %w[exited 256 yes], %w[exited 00 yes], %w[unknown none yes]].each do |args|
      assert_raises(ArgumentError, args.inspect) { F.execution(*args) }
    end
  end

  def test_current_report_admitted_and_digest_preserved
    File.write(@report_path, report)
    assert_equal 'admitted_ssh_report', admit
    assert_equal report, File.read(File.join(@root, 'host.json'))
    assert_equal report, File.read(File.join(@root, 'raw/host.json'))
    receipt = JSON.parse(File.read(File.join(@root, 'raw/ssh-binding.json')))
    assert_equal Digest::SHA256.hexdigest(report), receipt['report_sha256']
    assert_equal @id, receipt['run_id']
    assert_equal "0\n", File.read(File.join(@root, 'host.exit'))
    assert_equal 0o600, File.stat(File.join(@root, 'host.json')).mode & 0o777
    assert_raises(ArgumentError) { admit }
  end

  def test_stale_report_cannot_be_admitted
    stale = report('2' * 64)
    File.write(@report_path, stale)
    assert_equal 'unbound_ssh_report', admit
    assert_equal stale, File.read(File.join(@root, 'raw/host.json'))
    refute File.exist?(File.join(@root, 'host.json'))
  end

  def test_uncertain_cleanup_never_reads_or_admits_report
    File.write(@report_path, report)
    assert_equal 'container_cleanup_unconfirmed', admit('cleanup_unconfirmed', 'none', 'no')
    assert File.exist?(@report_path)
    refute File.exist?(File.join(@root, 'raw/host.json'))
    refute File.exist?(File.join(@root, 'host.json'))
  end

  def test_timeout_preserves_bounded_native_output_but_does_not_admit
    File.write(@report_path, report)
    assert_equal 'unbound_ssh_report', admit('timeout_or_signal', 'none', 'yes')
    assert_equal report, File.read(File.join(@root, 'raw/host.json'))
    refute File.exist?(File.join(@root, 'host.json'))
  end

  def test_symlink_report_never_admitted
    File.write(File.join(@root, 'other'), report)
    File.symlink(File.join(@root, 'other'), @report_path)
    assert_equal 'unbound_ssh_report', admit
    refute File.exist?(File.join(@root, 'raw/host.json'))
    refute File.exist?(File.join(@root, 'host.json'))
  end
end
