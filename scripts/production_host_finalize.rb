# frozen_string_literal: true

require 'time'
require_relative 'production_host_package'
require_relative 'production_inventory'
require_relative 'production_host_audit'

# Offline finalization of a package created by the embedded planner. The
# caller is the trusted host execution boundary, never the SSH target.
module ProductionHostFinalize
  module_function
  STATES = %w[exited execution_error timeout_or_signal cleanup_unconfirmed].freeze

  def manifest(directory, run_id)
    raise ArgumentError unless ProductionHostBinding::RUN_ID.match?(run_id)
    raw = File.open(File.join(directory, 'run.json'), File::RDONLY | File::NOFOLLOW | File::NONBLOCK) do |f|
      raise ArgumentError unless f.stat.file? && f.stat.uid == Process.uid && (f.stat.mode & 0o077).zero? && f.stat.size.between?(1, 16_384)
      f.read(16_385)
    end
    raise ArgumentError unless raw && raw.bytesize <= 16_384
    m = ProductionConfig.object(AuditStrictJSON.parse(raw), %w[schema_version scope policy started_at binding])
    raise ArgumentError unless m['schema_version'].eql?(1) && m['scope'] == 'host' && ProductionConfig.matches(m['policy'], ProductionConfig::ID)
    d = ProductionConfig.object(m['binding'], %w[run_id target_id host port user fingerprint nonce challenge])
    raise ArgumentError unless d['run_id'] == run_id && ProductionConfig.matches(d['target_id'], ProductionConfig::ID) && ProductionConfig.matches(d['nonce'], ProductionHostBinding::HEX)
    raise ArgumentError unless ProductionConfig.port(d['port']) && ProductionConfig.matches(d['user'], ProductionConfig::USER) && d['user'] != 'root' && ProductionConfig.matches(d['fingerprint'], ProductionConfig::FINGERPRINT)
    ProductionConfig.ip(d['host']) unless ProductionConfig.matches(d['host'], ProductionConfig::HOST) && !d['host'].match?(/\A[0-9.]+\z/)
    ProductionHostBinding.spec(d)
    started = Time.iso8601(m.fetch('started_at'))
    raise ArgumentError unless (Time.now.utc - started).between?(-5, 900)
    m
  end

  def execution(state, code, cleanup)
    raise ArgumentError unless STATES.include?(state) && %w[yes no].include?(cleanup)
    raise ArgumentError unless code == 'none' || (code.match?(/\A(?:0|[1-9][0-9]{0,2})\z/) && code.to_i <= 255)
    native = code == 'none' ? nil : code.to_i
    raise ArgumentError unless (state == 'exited') == !native.nil?
    raise ArgumentError unless (state == 'cleanup_unconfirmed') == (cleanup == 'no')
    { state: state, native_exit: native, cleanup_confirmed: cleanup == 'yes' }
  end

  def admit(directory:, descriptor:, execution:)
    # Refuse replay or partial publication, even if a previous attempt failed.
    %w[raw host.json host.exit summary.json .summary.tmp].each do |name|
      path = File.join(directory, name)
      raise ArgumentError if File.exist?(path) || File.symlink?(path)
    end
    raw_dir = File.join(directory, 'raw')
    Dir.mkdir(raw_dir, 0o700)
    ProductionHostTransport.write(File.join(raw_dir, 'execution.json'), JSON.generate(execution) + "\n")
    return 'container_cleanup_unconfirmed' unless execution[:cleanup_confirmed]
    reports = ProductionHostTransport.private_path(File.join(directory, 'reports'), directory: true)
    report = ProductionHostAudit.read_report(File.join(reports, 'host.json'))
    ProductionHostTransport.write(File.join(raw_dir, 'host.json'), report) if report
    code = execution[:native_exit]
    ProductionHostTransport.write(File.join(raw_dir, 'host.exit'), "#{code}\n") if code
    receipt = ProductionHostBinding.receipt(descriptor: descriptor, report: report, execution: execution)
    return 'unbound_ssh_report' unless receipt
    ProductionHostTransport.write(File.join(raw_dir, 'ssh-binding.json'), JSON.generate(receipt) + "\n")
    ProductionHostTransport.write(File.join(directory, 'host.json'), report)
    ProductionHostTransport.write(File.join(directory, 'host.exit'), "#{code}\n")
    'admitted_ssh_report'
  end

  def run(directory:, run_id:, state:, code:, cleanup:)
    directory = ProductionHostTransport.private_path(directory, directory: true)
    m = manifest(directory, run_id)
    e = execution(state, code, cleanup)
    require_relative 'audit_run'
    d = m.fetch('binding')
    admission = admit(directory: directory, descriptor: d, execution: e)
    inventory = ProductionHostInventory.specs + [ProductionHostBinding.spec(d)]
    run = { id: run_id, scope: 'host', as_of: Time.iso8601(m.fetch('started_at')).to_date.iso8601,
      started_at: m.fetch('started_at'), execution_mode: 'pinned-ssh-host', target_id: d.fetch('target_id'),
      policy: m.fetch('policy'), stage_admission: { 'host' => admission } }
    summary = AuditRun.finalize(directory: directory, run: run, stages: [{ name: 'host', inventory: inventory }])
    AuditRun.write(directory, summary)
    summary.fetch(:exit_code)
  end
end

if $PROGRAM_NAME == __FILE__
  begin
    raise ArgumentError unless ARGV.size == 5
    directory, run_id, state, code, cleanup = ARGV
    exit ProductionHostFinalize.run(directory: directory, run_id: run_id, state: state, code: code, cleanup: cleanup)
  rescue StandardError
    warn 'baselinectl: host finalization failed'
    exit 1
  end
end
