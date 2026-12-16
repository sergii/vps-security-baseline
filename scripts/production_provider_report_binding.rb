# frozen_string_literal: true
require_relative 'production_cross_layer_binding'
require_relative 'production_provider_input_binding'
require_relative 'production_provider_inventory'

# The trusted runtime prepares inputs from its selected inventory/policy,
# then admits the native Cinc report only against those exact inputs.
module ProductionProviderReportBinding
  module_function

  def prepare(config:, target_id:, descriptor:, started_at:, provider_evidence:, max_ttl_seconds: 60)
    target = config.fetch('targets').fetch(target_id)
    raise ArgumentError unless descriptor.fetch('target_id') == target_id
    ProductionMetadataContext.build(descriptor: descriptor, target: target)
    context = ProductionProviderEvidence.context(target: target, run_id: descriptor.fetch('run_id'),
      started_at: started_at, max_ttl_seconds: max_ttl_seconds)
    ports = config.fetch('policies').fetch(target.fetch('policy')).fetch('allowed_public_tcp_ports')
    raise ArgumentError unless ports.is_a?(Array) && ports.size <= 65_535 &&
      ports.all? { |port| ProductionConfig.port(port) } && ports.uniq == ports
    inputs = { 'context' => JSON.generate(context), 'policy' => JSON.generate('allowed_public_tcp_ports' => ports),
      'provider' => provider_evidence }.transform_values { |value| value.dup.freeze }.freeze
    nonce = descriptor.fetch('challenge')
    { inputs: inputs, nonce: nonce, challenge: ProductionProviderInputBinding.challenge(nonce: nonce, inputs: inputs) }
  end

  def classify(provider_report:, provider_execution:, now: Time.now.utc, **arguments)
    state, receipt = ProductionCrossLayerBinding.classify(**arguments, now: now)
    return [state, {}] unless state == :valid
    prepared = prepare(**arguments.slice(:config, :target_id, :descriptor, :started_at, :provider_evidence, :max_ttl_seconds))
    specs = ProductionProviderInventory.specs(binding_challenge: prepared.fetch(:challenge))
    statuses = ProductionCrossLayerBinding.native_findings(provider_report, provider_execution, specs, now.utc.to_date)
    required = [ProductionProviderInventory::BINDING, ProductionProviderInventory::INTEGRITY, ProductionProviderInventory::AVAILABILITY]
    raise ArgumentError unless required.all? { |id| statuses.fetch(id) == 'PASS' }
    raise ArgumentError unless statuses.values.all? { |status| %w[PASS FAIL].include?(status) }
    [:valid, receipt.merge('binding' => 'pinned-ssh-hetzner-provider-report-v1',
      'provider_input_challenge' => prepared.fetch(:challenge),
      'provider_policy_sha256' => Digest::SHA256.hexdigest(prepared.fetch(:inputs).fetch('policy')),
      'provider_context_sha256' => Digest::SHA256.hexdigest(prepared.fetch(:inputs).fetch('context')),
      'provider_report_sha256' => Digest::SHA256.hexdigest(provider_report),
      'provider_native_exit' => provider_execution.fetch(:native_exit))]
  rescue StandardError
    [:error, {}]
  end
end
