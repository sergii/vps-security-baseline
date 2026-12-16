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
  def self.specs
    CONTROLS.map do |id, (label, gate, dependencies)|
      spec = { profile: PROFILE, id: id, layer: 'provider', required: true, assertion_count: 1, assertion_labels: [[label]] }
      spec[:gate] = gate if gate
      spec[:requires] = dependencies.map { |dep| [PROFILE, dep] } unless dependencies.empty?
      spec
    end
  end
end
