# frozen_string_literal: true

# Independent expected controls shared by stage and composite acceptance.
require_relative '../../../scripts/production_inventory'
PhaseCHostInventory = ProductionHostInventory

module PhaseCDockerInventory
  def self.specs
    profile = 'vps-docker'
    [
      ['docker-observation-gate', 'Docker configuration observation is complete'],
      ['docker-privilege-policy', 'Docker configured privilege policy disables privilege escalation and drops capabilities'],
      ['docker-publishing-policy', 'Docker configured publishing policy restricts requested host bindings to loopback']
    ].map do |id, label|
      spec = { profile: profile, id: id, layer: 'host', required: true, assertion_count: 1, assertion_labels: [[label]] }
      if id.end_with?('-gate')
        spec[:gate] = :integrity
      else
        spec[:requires] = [[profile, 'docker-observation-gate']]
      end
      spec
    end
  end
end
