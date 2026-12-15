# frozen_string_literal: true

# Independent expected controls shared by stage and composite acceptance.
module PhaseCHostInventory
  PROFILE = 'vps-host'
  CONTROLS = {
    'ssh-effective-gate' => ['effective SSH observation is authorized and complete', :integrity, nil],
    'ssh-password-policy' => ['SSH password policy disables password and keyboard interactive authentication', nil, 'ssh-effective-gate'],
    'ssh-root-policy' => ['SSH root policy disables root login', nil, 'ssh-effective-gate'],
    'ssh-mode-gate' => ['SSH mode observation is complete', :integrity, nil],
    'ssh-mode-policy' => ['SSH config mode policy restricts permissions to owner', nil, 'ssh-mode-gate'],
    'apt-gate' => ['APT observation is complete', :integrity, nil],
    'apt-periodic-policy' => ['APT periodic policy enables daily package list refresh and unattended upgrades', nil, 'apt-gate'],
    'listener-gate' => ['TCP listener observation is complete', :integrity, nil],
    'postgres-port-policy' => ['postgres-port-policy has no non-loopback TCP listener on the policy port', nil, 'listener-gate'],
    'redis-port-policy' => ['redis-port-policy has no non-loopback TCP listener on the policy port', nil, 'listener-gate'],
    'firewall-gate' => ['nftables observation is authorized and complete', :integrity, nil],
    'firewall-default-policy' => ['firewall input default policy has a drop base chain for both address families', nil, 'firewall-gate'],
    'postgres-config-gate' => ['postgres effective configuration observation is authorized and complete', :integrity, nil],
    'postgres-config-policy' => ['postgres effective binding policy restricts configured bind addresses to loopback', nil, 'postgres-config-gate'],
    'redis-config-gate' => ['redis effective configuration observation is authorized and complete', :integrity, nil],
    'redis-config-policy' => ['redis effective binding policy restricts configured bind addresses to loopback', nil, 'redis-config-gate']
  }.freeze
  def self.specs
    CONTROLS.map do |id, (label, gate, dependency)|
      spec = { profile: PROFILE, id: id, layer: 'host', required: true, assertion_count: 1, assertion_labels: [[label]] }
      spec[:gate] = gate if gate
      spec[:requires] = [[PROFILE, dependency]] if dependency
      spec
    end
  end
end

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
