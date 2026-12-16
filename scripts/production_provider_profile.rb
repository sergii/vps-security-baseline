# frozen_string_literal: true
require_relative 'production_provider_evidence'
require_relative 'production_provider_input_binding'

# Load only trusted local inputs and admitted facts. Policy assertions belong
# to the Cinc profile. This is not a provider or cross-layer verdict.
module ProductionProviderProfile
  module_function
  def private_json(path, limit)
    raw = File.open(path, File::RDONLY | File::NOFOLLOW | File::NONBLOCK) do |file|
      raise ArgumentError unless file.stat.file? && file.stat.uid == Process.uid && (file.stat.mode & 0o077).zero? && file.stat.size.between?(1, limit)
      file.read(limit + 1)
    end
    raise ArgumentError unless raw && raw.bytesize <= limit
    AuditStrictJSON.parse(raw)
  end

  def snapshot(directory, now: Time.now.utc)
    context = private_json(File.join(directory, 'context.json'), 16_384)
    policy = ProductionConfig.object(private_json(File.join(directory, 'policy.json'), 524_288), %w[allowed_public_tcp_ports])
    ports = policy.fetch('allowed_public_tcp_ports')
    raise ArgumentError unless ports.is_a?(Array) && ports.size <= 65_535 && ports.all? { |port| ProductionConfig.port(port) } && ports.uniq == ports
    state, data = ProductionProviderEvidence.read(File.join(directory, 'provider.json'), context: context, now: now)
    [state, data, ports]
  rescue ArgumentError, TypeError, KeyError, JSON::ParserError, SystemCallError, IOError, ProductionConfig::Invalid
    [:error, {}, []]
  end
  # In bound mode parse and hash the same in-memory bytes, never a second read.
  def bound_snapshot(directory, nonce:, now: Time.now.utc)
    inputs = ProductionProviderInputBinding::MAX_BYTES.to_h do |name, limit|
      [name, ProductionProviderInputBinding.read_raw(File.join(directory, "#{name}.json"), limit)]
    end
    challenge = ProductionProviderInputBinding.challenge(nonce: nonce, inputs: inputs)
    context = AuditStrictJSON.parse(inputs.fetch('context'))
    policy = ProductionConfig.object(AuditStrictJSON.parse(inputs.fetch('policy')), %w[allowed_public_tcp_ports])
    ports = policy.fetch('allowed_public_tcp_ports')
    raise ArgumentError unless ports.is_a?(Array) && ports.size <= 65_535 && ports.all? { |port| ProductionConfig.port(port) } && ports.uniq == ports
    state, data = ProductionProviderEvidence.classify(inputs.fetch('provider'), context: context, now: now)
    [state, data, ports, challenge]
  rescue ArgumentError, TypeError, KeyError, JSON::ParserError, SystemCallError, IOError, ProductionConfig::Invalid
    [:error, {}, [], nil]
  end
end
