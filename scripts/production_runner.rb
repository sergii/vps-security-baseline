# frozen_string_literal: true

require 'digest'
require 'fileutils'
require 'json'
require 'securerandom'
require 'time'
require 'tmpdir'
require_relative 'production_plan'
require_relative 'production_inventory'
require_relative 'production_host_binding'

# Offline integration seam only. No live credentials, endpoints or transport
# are selected here. Actual production identity and Cinc transport must be
# accepted before this coordinator can be enabled in the public CLI.
module ProductionRunner
  module_function
  MAX_REPORT_BYTES = 16 * 1024 * 1024
  NATIVE_EXITS = [0, 100, 101].freeze

  def inventory(name)
    return ProductionHostInventory.specs if name == 'host'

    # No authoritative production policy exists for these stages yet. A
    # missing implementation is an execution error, not a skipped control.
    [{ profile: 'audit', id: "#{name}-production-coverage", layer: 'execution',
       required: true, assertion_count: 1 }]
  end

  def write_private(path, data)
    File.open(path, File::WRONLY | File::CREAT | File::EXCL, 0o600) { |f| f.write(data) }
  end

  def fixture_binding(request, report, code)
    # This is a synthetic receipt used only by trusted offline test adapters.
    # It is NOT proof of SSH authentication or of cross-layer target identity.
    { 'run_id' => request.fetch('run_id'), 'target_id' => request.fetch('target_id'),
      'stage' => request.fetch('stage'), 'mode' => 'offline-fixture',
      'report_sha256' => Digest::SHA256.hexdigest(report), 'native_exit' => code }
  end

  def execute_stage(directory, request, executor)
    name = request.fetch('stage')
    return 'not_implemented' unless name == 'host' && executor

    raw = File.join(directory, 'raw', name)
    Dir.mkdir(raw, 0o700)
    begin
      result = executor.call(request)
      return 'invalid_stage_result' unless result.is_a?(Hash)
      report = result[:report]
      code = result[:native_exit]
      valid_report = report.is_a?(String) && report.bytesize.between?(1, MAX_REPORT_BYTES)
      valid_exit = code.is_a?(Integer) && code.between?(0, 255)
      write_private(File.join(raw, 'report.json'), report) if valid_report
      write_private(File.join(raw, 'native.exit'), "#{code}\n") if valid_exit
      return 'invalid_stage_result' unless valid_report && valid_exit
      return 'native_process_error' unless NATIVE_EXITS.include?(code)
      return 'unbound_fixture_report' unless result[:binding].eql?(fixture_binding(request, report, code))

      if (descriptor = request['ssh_binding'])
        return 'unbound_ssh_report' unless descriptor['run_id'] == request['run_id'] && descriptor['target_id'] == request['target_id']
        receipt = ProductionHostBinding.receipt(descriptor: descriptor, report: report, execution: result[:execution])
        return 'unbound_ssh_report' unless receipt && receipt['native_exit'] == code
        write_private(File.join(raw, 'ssh-binding.json'), JSON.generate(receipt) + "\n")
      end
      write_private(File.join(raw, 'fixture-binding.json'), JSON.generate(result[:binding]) + "\n")
      # Only a bounded, fixture-bound report reaches the existing normalizer.
      # Unadmitted native output stays private and cannot become a finding.
      write_private(File.join(directory, "#{name}.json"), report)
      write_private(File.join(directory, "#{name}.exit"), "#{code}\n")
      'admitted_fixture_report'
    rescue StandardError
      # Never include arbitrary exception messages, credentials or stderr.
      'stage_execution_error'
    end
  end

  def run(config:, target_id:, scope:, artifacts_root:, fixture_executor:, mode:, bind_host: false)
    raise ArgumentError, 'live execution unavailable' unless mode == 'offline-fixture'
    plan = ProductionPlan.build(config: config, target_id: target_id, scope: scope)
    require_relative 'audit_run'
    root = File.realpath(artifacts_root)
    raise ArgumentError, 'private artifacts directory required' unless File.directory?(root) && File.stat(root).uid == Process.uid && (File.stat(root).mode & 0o077).zero?
    directory = Dir.mktmpdir('production-fixture.', root)
    Dir.mkdir(File.join(directory, 'raw'), 0o700)
    started = Time.now.utc
    id = SecureRandom.hex(12)
    raise ArgumentError, 'invalid host binding mode' unless [true, false].include?(bind_host)
    host_descriptor = ProductionHostBinding.descriptor(config: config, target_id: target_id, run_id: id) if bind_host
    states = {}
    specs = plan.fetch('stages').map do |name|
      request = { 'run_id' => id, 'target_id' => target_id.dup.freeze, 'stage' => name.dup.freeze,
                  'mode' => mode.dup.freeze }.transform_values(&:freeze)
      stage_inventory = inventory(name)
      if name == 'host' && host_descriptor
        request['ssh_binding'] = host_descriptor
        stage_inventory = stage_inventory + [ProductionHostBinding.spec(host_descriptor)]
      end
      states[name] = execute_stage(directory, request.freeze, fixture_executor)
      { name: name, inventory: stage_inventory }
    end
    descriptor = { id: id, scope: "fixture-#{scope}", as_of: started.to_date.iso8601,
                   started_at: started.iso8601(6), execution_mode: mode,
                   target_id: target_id, stage_admission: states }
    summary = AuditRun.finalize(directory: directory, run: descriptor, stages: specs)
    AuditRun.write(directory, summary)
    { directory: directory, exit_code: summary.fetch(:exit_code), summary: summary }
  end
end
