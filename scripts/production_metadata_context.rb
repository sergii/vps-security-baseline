# frozen_string_literal: true
require_relative 'production_host_binding'
require_relative 'production_hetzner_identity'

# Local expected identity, created before the SSH observation. Bind the
# expected provider facts to the fresh SSH descriptor, not to the response.
module ProductionMetadataContext
  module_function
  PROFILE = 'vps-provider-ssh-identity'
  BINDING = 'metadata-ssh-binding'
  INTEGRITY = 'metadata-integrity'
  AVAILABLE = 'metadata-available'

  def build(descriptor:, target:)
    ProductionHostBinding.spec(descriptor)
    ssh = target.fetch('ssh')
    ProductionConfig.require_valid(%w[host port user].all? { |key| descriptor.fetch(key).eql?(ssh.fetch(key)) } && descriptor.fetch('fingerprint') == ssh.fetch('host_key_fingerprint'))
    wanted = ProductionHetznerIdentity.expected(target)
    id = descriptor.fetch('run_id')
    challenge = Digest::SHA256.hexdigest(JSON.generate([descriptor.fetch('challenge'), wanted.fetch('provider_server_id'), wanted.fetch('public_ipv4')]))
    { 'run_id' => id, 'challenge' => challenge, 'expected' => wanted }
  end

  def validate(context)
    ProductionConfig.object(context, %w[run_id challenge expected])
    ProductionConfig.require_valid(ProductionConfig.matches(context['run_id'], ProductionHostBinding::RUN_ID) && ProductionConfig.matches(context['challenge'], ProductionHostBinding::HEX))
    wanted = ProductionConfig.object(context.fetch('expected'), %w[provider_server_id public_ipv4])
    target = { 'provider' => 'hetzner', 'cloud' => { 'server_id' => wanted['provider_server_id'], 'public_ipv4' => wanted['public_ipv4'] } }
    ProductionConfig.require_valid(wanted == ProductionHetznerIdentity.expected(target))
    target
  end

  def read(path)
    raw = File.open(path, File::RDONLY | File::NOFOLLOW | File::NONBLOCK) do |f|
      ProductionConfig.require_valid(f.stat.file? && f.stat.uid == Process.uid && (f.stat.mode & 0o077).zero? && f.stat.size.between?(1, 4096))
      f.read(4097)
    end
    ProductionConfig.require_valid(raw && raw.bytesize <= 4096)
    context = AuditStrictJSON.parse(raw)
    validate(context)
    context
  end

  def observe(context:, command:)
    target = validate(context)
    challenge = context.fetch('challenge')
    result = command.call("/usr/bin/printf '%s' '#{challenge}'")
    return [false, :error] unless result.exit_status.eql?(0) && result.stdout == challenge
    state, = ProductionHetznerIdentity.observe(target: target, command: command)
    [true, state]
  rescue StandardError
    [false, :error]
  end

  def specs(context)
    validate(context)
    [[BINDING, "metadata SSH binding observed #{context.fetch('challenge')}", :integrity, []],
     [INTEGRITY, 'metadata observation is consistent', :integrity, [BINDING]],
     [AVAILABLE, 'metadata observation is complete', :availability, [BINDING, INTEGRITY]]].map do |id, label, gate, dependencies|
      spec = { profile: PROFILE, id: id, layer: 'identity', required: true, assertion_count: 1, assertion_labels: [[label]], gate: gate }
      spec[:requires] = dependencies.map { |dep| [PROFILE, dep] } unless dependencies.empty?
      spec
    end
  end
end
