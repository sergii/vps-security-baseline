# frozen_string_literal: true
require 'json'
require 'tmpdir'
require 'fileutils'
require_relative 'production_plan'
require_relative 'production_ssh'

# Internal candidate for the pinned Cinc SSH transport. Preparing argv is
# not authentication, authorization or evidence of a successful audit.
module ProductionHostTransport
  module_function
  IMAGE = /\Acincproject\/auditor@sha256:[0-9a-f]{64}\z/

  def private_path(path, directory: false)
    stat = File.lstat(path)
    valid = directory ? stat.directory? : stat.file?
    ProductionConfig.require_valid(valid && stat.uid == Process.uid && (stat.mode & 0o077).zero?)
    resolved = File.realpath(path)
    ProductionConfig.require_valid(resolved.ascii_only? && !resolved.match?(/[",\x00-\x1f\x7f]/))
    resolved
  end

  def mount(source, target, readonly: true)
    ProductionConfig.require_valid(source.start_with?('/') && !source.match?(/[",\x00-\x1f\x7f]/))
    ['--mount', "type=bind,src=#{source},dst=#{target}#{readonly ? ',readonly' : ''}"]
  end

  def write(path, data)
    File.open(path, File::WRONLY | File::CREAT | File::EXCL, 0o600) { |f| f.write(data) }
  end

  # Shared by the host-side candidate and offline embedded-Ruby planner.
  # The private key itself is never needed to generate these files.
  def write_configuration(keys:, config:, target_id:, known_hosts:, binding_challenge:)
    inputs = ProductionPlan.host_inputs(config: config, target_id: target_id)
    unless binding_challenge.nil?
      ProductionConfig.require_valid(ProductionConfig.matches(binding_challenge, /\A[0-9a-f]{64}\z/))
      inputs['binding_challenge'] = binding_challenge
    end
    ssh = config.fetch('targets').fetch(target_id).fetch('ssh')
    trust = ProductionSSH.prepare(ssh: ssh, known_hosts_path: known_hosts)
    write(File.join(keys, 'known_hosts'), trust.fetch(:known_hosts))
    write(File.join(keys, 'ssh_config'), trust.fetch(:ssh_config))
    credentials = trust.fetch(:config)
    credentials.fetch('credentials').fetch('ssh').fetch('production')['key_files'] = ['/client-key']
    write(File.join(keys, 'config.json'), JSON.generate(credentials))
    write(File.join(keys, 'inputs.yml'), YAML.dump(inputs))
  end

  # The caller supplies a trusted checkout and an explicitly selected key.
  # No SSH agent socket, inherited SSH config, cloud token or Docker socket.
  # No execution is performed here. The transport must first pass isolated
  # Cinc acceptance; its output cannot be admitted as a production report yet.
  def prepare(config:, target_id:, checkout:, artifacts_root:, private_key:, known_hosts:, binding_challenge: nil)
    root = private_path(artifacts_root, directory: true)
    key = private_path(private_key)
    checkout = File.realpath(checkout)
    profile = File.realpath(File.join(checkout, 'profiles/host'))
    ProductionConfig.require_valid(profile == File.join(checkout, 'profiles/host') && File.directory?(profile))
    image_path = File.join(checkout, 'runtime/cinc-image.txt')
    image = File.open(image_path, File::RDONLY | File::NOFOLLOW | File::NONBLOCK) do |f|
      ProductionConfig.require_valid(f.stat.file? && f.stat.size <= 256)
      f.read(257).strip
    end
    ProductionConfig.require_valid(IMAGE.match?(image) && Process.uid != 0)
    work = Dir.mktmpdir('host-transport.', root)
    keys = File.join(work, 'config')
    reports = File.join(work, 'reports')
    Dir.mkdir(keys, 0o700)
    Dir.mkdir(reports, 0o700)
    write_configuration(keys: keys, config: config, target_id: target_id, known_hosts: known_hosts, binding_challenge: binding_challenge)
    argv = ['docker', 'run', '--rm', '--pull=never', '--platform', 'linux/amd64',
            '--user', "#{Process.uid}:#{Process.gid}", '--network', 'bridge',
            '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '-e', 'HOME=/tmp']
    argv += mount(keys, '/keys')
    argv += mount(key, '/client-key')
    argv += mount(File.join(keys, 'known_hosts'), '/etc/ssh/ssh_known_hosts')
    argv += mount(profile, '/profile')
    argv += mount(reports, '/artifacts', readonly: false)
    argv += [image, 'exec', '/profile', '-t', 'ssh://production', '--config', '/keys/config.json',
             '--input-file', '/keys/inputs.yml', '--no-create-lockfile', '--reporter', 'json:/artifacts/host.json']
    { directory: work, reports: reports, argv: argv, execution_available: false, authenticated: false }
  rescue StandardError
    FileUtils.remove_entry_secure(work) if work && File.directory?(work)
    raise ProductionConfig::Invalid, 'host transport preparation failed', cause: nil
  end
end
