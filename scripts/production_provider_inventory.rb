# frozen_string_literal: true

module ProductionProviderInventory
  PROFILE = 'vps-provider-production'
  INTEGRITY = 'provider-evidence-integrity'
  AVAILABILITY = 'provider-evidence-available'
  CONTROLS = {
    INTEGRITY => ['provider evidence integrity is valid', :integrity, []],
    AVAILABILITY => ['provider evidence availability is complete and current', :availability, [INTEGRITY]],
    'provider-firewall-attached' => ['provider firewall attachment has an applied firewall', nil, [INTEGRITY, AVAILABILITY]],
    'provider-inbound-tcp-policy' => ['provider inbound TCP policy allows only explicitly listed ports across all rules', nil, [INTEGRITY, AVAILABILITY]],
    'provider-inbound-protocol-policy' => ['provider inbound protocol policy allows only TCP and ICMP', nil, [INTEGRITY, AVAILABILITY]]
  }.freeze
  BINDING = 'provider-input-binding'
  def self.specs(binding_challenge: nil)
    specs = CONTROLS.map do |id, (label, gate, dependencies)|
      spec = { profile: PROFILE, id: id, layer: 'provider', required: true, assertion_count: 1, assertion_labels: [[label]] }
      spec[:gate] = gate if gate
      dependencies = [BINDING] if binding_challenge && id == INTEGRITY
      spec[:requires] = dependencies.map { |dep| [PROFILE, dep] } unless dependencies.empty?
      spec
    end
    if binding_challenge
      raise ArgumentError unless binding_challenge.is_a?(String) && binding_challenge.match?(/\A[0-9a-f]{64}\z/)
      specs.unshift({ profile: PROFILE, id: BINDING, layer: 'identity', required: true,
        assertion_count: 1, assertion_labels: [["provider input binding observed #{binding_challenge}"]], gate: :integrity })
    end
    specs
  end
end
