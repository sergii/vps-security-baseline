# frozen_string_literal: true

require_relative 'production_config'
require_relative 'production_provider'

# Planning is local, deterministic and deliberately does not certify readiness.
module ProductionPlan
  STAGES = { 'host' => %w[host].freeze, 'full' => %w[host docker provider network].freeze }.freeze
  module_function

  def host_inputs(config:, target_id:)
    plan = build(config: config, target_id: target_id, scope: 'host')
    policy = config.fetch('policies').fetch(plan.fetch('policy'))
    { 'observation_mode' => 'production', 'ssh_contexts' => policy.fetch('ssh_contexts').map { |context| context.transform_values { |value| value.is_a?(String) ? value.dup : value } } }
  end

  def build(config:, target_id:, scope:)
    raise ProductionConfig::Invalid, 'unknown target or scope' unless STAGES.key?(scope) && config.fetch('targets').key?(target_id)
    target = config.fetch('targets').fetch(target_id)
    {
      'schema_version' => 1, 'target_id' => target_id, 'scope' => scope,
      'provider' => target.fetch('provider'), 'policy' => target.fetch('policy'),
      'stages' => STAGES.fetch(scope).dup, 'execution_available' => false,
      'full_compliance' => false
    }
  end
end
