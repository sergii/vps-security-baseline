# frozen_string_literal: true

require 'json'
require 'securerandom'
require 'time'
require_relative 'production_host_binding'
require_relative 'production_host_transport'

# Offline preparation for the host-side Bash runtime. No private key, Docker
# socket, generated shell commands or network access are needed here.
module ProductionHostPackage
  module_function

  def prepare(inventory_path:, policy_path:, target_id:, artifacts_root:, known_hosts:)
    config = ProductionConfig.load(inventory_path: inventory_path, policy_path: policy_path)
    plan = ProductionPlan.build(config: config, target_id: target_id, scope: 'host')
    root = ProductionHostTransport.private_path(artifacts_root, directory: true)
    ProductionConfig.require_valid(Process.uid != 0)
    started = Time.now.utc
    id = SecureRandom.hex(12)
    descriptor = ProductionHostBinding.descriptor(config: config, target_id: target_id, run_id: id)
    directory = File.join(root, "production-host.#{id}")
    Dir.mkdir(directory, 0o700)
    created = true
    keys = File.join(directory, 'config')
    Dir.mkdir(keys, 0o700)
    Dir.mkdir(File.join(directory, 'reports'), 0o700)
    ProductionHostTransport.write_configuration(keys: keys, config: config, target_id: target_id,
      known_hosts: known_hosts, binding_challenge: descriptor.fetch('challenge'))
    manifest = { 'schema_version' => 1, 'scope' => 'host', 'policy' => plan.fetch('policy'),
      'started_at' => started.iso8601(6), 'binding' => descriptor }
    ProductionHostTransport.write(File.join(directory, 'run.json'), JSON.generate(manifest) + "\n")
    # Only a fixed-format directory name is returned to the shell. No argv,
    # shell fragment, arbitrary mount path or credential is serialized there.
    File.basename(directory)
  rescue StandardError
    FileUtils.remove_entry_secure(directory) if created && File.directory?(directory)
    raise ProductionConfig::Invalid, 'host package preparation failed', cause: nil
  end
end

# Private entry point for the embedded Ruby container, not a public CLI.
if $PROGRAM_NAME == __FILE__
  begin
    raise ArgumentError unless ARGV.size == 6 && ARGV.first == 'prepare'
    _, inventory, policy, target, artifacts, known = ARGV
    puts ProductionHostPackage.prepare(inventory_path: inventory, policy_path: policy,
      target_id: target, artifacts_root: artifacts, known_hosts: known)
  rescue StandardError
    warn 'baselinectl: host package preparation failed'
    exit 1
  end
end
