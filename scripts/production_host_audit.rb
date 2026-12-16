# frozen_string_literal: true

require 'fileutils'
require 'json'
require 'securerandom'
require 'time'
require_relative 'production_host_binding'
require_relative 'production_host_execution'
require_relative 'production_inventory'

# Internal host-only coordinator. There is no fixture executor or report
# argument. The public CLI must remain gated until transport acceptance.
module ProductionHostAudit
  module_function
  CHECKOUT = File.realpath(File.join(__dir__, '..')).freeze

  def write(path, data)
    File.open(path, File::WRONLY | File::CREAT | File::EXCL, 0o600) { |f| f.write(data) }
  end

  def read_report(path)
    File.open(path, File::RDONLY | File::NOFOLLOW | File::NONBLOCK) do |file|
      return nil unless file.stat.file? && file.stat.size.between?(1, ProductionHostBinding::MAX_BYTES)
      raw = file.read(ProductionHostBinding::MAX_BYTES + 1)
      raw if raw && raw.bytesize.between?(1, ProductionHostBinding::MAX_BYTES)
    end
  rescue SystemCallError, IOError
    nil
  end

  # Private run directories and a trusted local Docker daemon are prerequisites.
  # Never treat caller-supplied reports, fixture receipts or process exit alone
  # as evidence. Keep bounded native output even when admission is rejected.
  def collect(directory:, config:, target_id:, descriptor:, private_key:, known_hosts:, timeout:)
    raw = File.join(directory, 'raw')
    Dir.mkdir(raw, 0o700)
    candidate = nil
    execution = nil
    report = nil
    state = 'execution_error'
    begin
      candidate = ProductionHostTransport.prepare(config: config, target_id: target_id,
        checkout: CHECKOUT, artifacts_root: directory, private_key: private_key,
        known_hosts: known_hosts, binding_challenge: descriptor.fetch('challenge'))
      execution = ProductionHostExecution.execute(candidate, timeout: timeout)
      report = read_report(File.join(candidate.fetch(:reports), 'host.json'))
      state = 'unbound_ssh_report'
    rescue StandardError
      # Never serialize arbitrary exception messages or native diagnostics.
      state = 'execution_error'
    end
    write(File.join(raw, 'host.json'), report) if report
    code = execution && execution[:native_exit]
    write(File.join(raw, 'host.exit'), "#{code}\n") if code.is_a?(Integer) && code.between?(0, 255)
    # Remove generated configuration only when the execution boundary confirms
    # that the container no longer owns the mounts. Retain on uncertain cleanup.
    if candidate && execution && execution[:cleanup_confirmed] == true
      begin
        FileUtils.remove_entry_secure(candidate.fetch(:directory))
      rescue StandardError
        return 'transport_cleanup_error'
      end
    elsif candidate
      return 'container_cleanup_unconfirmed'
    end
    return state unless state == 'unbound_ssh_report'
    receipt = ProductionHostBinding.receipt(descriptor: descriptor, report: report, execution: execution)
    return state unless receipt

    # Storage errors must abort finalization, not leave a partial admitted
    # report that the normalizer could mistake for a verified observation.
    write(File.join(raw, 'ssh-binding.json'), JSON.generate(receipt) + "\n")
    write(File.join(directory, 'host.json'), report)
    write(File.join(directory, 'host.exit'), "#{code}\n")
    'admitted_ssh_report'
  end

  def run(inventory_path:, policy_path:, target_id:, artifacts_root:, private_key:, known_hosts:, timeout: 90)
    raise ArgumentError, 'invalid timeout' unless timeout.is_a?(Integer) && timeout.between?(1, 300)
    config = ProductionConfig.load(inventory_path: inventory_path, policy_path: policy_path)
    plan = ProductionPlan.build(config: config, target_id: target_id, scope: 'host')
    require_relative 'audit_run'
    root = ProductionHostTransport.private_path(artifacts_root, directory: true)
    started = Time.now.utc
    id = SecureRandom.hex(12)
    descriptor = ProductionHostBinding.descriptor(config: config, target_id: target_id, run_id: id)
    directory = Dir.mktmpdir('production-host.', root)
    state = collect(directory: directory, config: config, target_id: target_id,
      descriptor: descriptor, private_key: private_key, known_hosts: known_hosts, timeout: timeout)
    inventory = ProductionHostInventory.specs + [ProductionHostBinding.spec(descriptor)]
    run = { id: id, scope: 'host', as_of: started.to_date.iso8601,
      started_at: started.iso8601(6), execution_mode: 'pinned-ssh-host', target_id: target_id,
      policy: plan.fetch('policy'), stage_admission: { 'host' => state } }
    summary = AuditRun.finalize(directory: directory, run: run,
      stages: [{ name: 'host', inventory: inventory }])
    AuditRun.write(directory, summary)
    { directory: directory, summary: summary, exit_code: summary.fetch(:exit_code) }
  end
end
