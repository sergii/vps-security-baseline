# frozen_string_literal: true
require_relative 'lab_preflight'

# Narrow plan review, not authorization to apply.
module PrivatePlanGate
  module_function
  TYPES = {'hcloud_server' => 'target', 'hcloud_network' => 'target',
    'hcloud_network_subnet' => 'target', 'hcloud_firewall' => 'guard'}.freeze
  CIDRS = {'hardened' => '10.91.1.0/24', 'noncompliant' => '10.91.2.0/24'}.freeze

  def review(plan:, request:)
    return 'blocked' unless LabPreflight.valid_request?(request) && plan.is_a?(Hash)
    version = plan['format_version'] || plan['plan_format_version']
    return 'blocked' unless version.is_a?(String) && version.match?(/\A1\.\d+\z/)
    changes = plan['resource_changes']
    return 'blocked' unless changes.is_a?(Array) && changes.size == 8 &&
      (!plan.key?('resource_drift') || plan['resource_drift'] == []) &&
      (!plan.key?('deferred_changes') || plan['deferred_changes'] == []) &&
      (!plan.key?('errored') || plan['errored'] == false) &&
      (!plan.key?('complete') || plan['complete'] == true)
    expected = TYPES.flat_map { |type, name| CIDRS.keys.map { |v| "#{type}.#{name}[\"#{v}\"]" } }
    return 'blocked' unless changes.all? { |r| r.is_a?(Hash) && r['address'].is_a?(String) } &&
      changes.map { |r| r['address'] }.sort == expected.sort &&
      changes.all? { |r| valid_change?(r, request) }
    'private_plan_review_only'
  rescue ArgumentError, TypeError, KeyError
    'blocked'
  end

  def valid_change?(r, request)
    type, variant = r.values_at('type', 'index')
    name = TYPES[type]
    return false unless name && CIDRS.key?(variant) && r['name'] == name && r['mode'] == 'managed' &&
      r['address'] == "#{type}.#{name}[\"#{variant}\"]" &&
      %w[registry.opentofu.org/hetznercloud/hcloud registry.terraform.io/hetznercloud/hcloud].include?(r['provider_name']) &&
      %w[module_address previous_address deposed].none? { |k| r.key?(k) }
    c = r['change']
    return false unless c.is_a?(Hash) && c['actions'] == ['create'] && c.key?('before') && c['before'].nil? &&
      !c.key?('importing') && c['after'].is_a?(Hash) && c['after_unknown'].is_a?(Hash)
    a, u = c.values_at('after', 'after_unknown')
    fields = case type
             when 'hcloud_server' then %w[name labels image server_type location backups public_net user_data]
             when 'hcloud_network' then %w[name labels ip_range]
             when 'hcloud_firewall' then %w[name labels rule]
             when 'hcloud_network_subnet' then %w[type network_zone ip_range]
             end
    return false unless fields.all? { |field| a.key?(field) && (field == 'public_net' || !unknown?(u[field])) }
    if type == 'hcloud_network_subnet'
      return a['type'] == 'cloud' && a['network_zone'] == 'eu-central' && a['ip_range'] == CIDRS[variant]
    end
    labels = {'owner' => C1Lease::OWNER, 'run_id' => request['run_id'],
      'created_at' => LabPreflight.timestamp(request['created_at']).strftime('%Y%m%dt%H%M%Sz'),
      'expires_at' => LabPreflight.timestamp(request['expires_at']).strftime('%Y%m%dt%H%M%Sz')}
    labels['variant'] = variant if type == 'hcloud_server'
    return false unless a['name'] == "vps-lab-#{request['run_id']}-#{variant}" && a['labels'] == labels
    case type
    when 'hcloud_network' then a['ip_range'] == CIDRS[variant]
    when 'hcloud_firewall' then a['rule'] == []
    when 'hcloud_server'
      net = a['public_net']
      unet = u['public_net']
      return false unless unet.nil? || unet == false || (unet.is_a?(Array) && unet.size == 1 &&
        unet.first.is_a?(Hash) && !unknown?(unet.first['ipv4_enabled']) && !unknown?(unet.first['ipv6_enabled']))
      a['image'] == request['image_id'].to_s && a['server_type'] == request['server_type'] &&
        a['location'] == request['location'] && a['backups'] == false &&
        net.is_a?(Array) && net.size == 1 && net.first.is_a?(Hash) &&
        net.first['ipv4_enabled'] == false && net.first['ipv6_enabled'] == false &&
        a['user_data'].is_a?(String) && a['user_data'].start_with?("#cloud-config\n")
    end
  end

  def unknown?(value)
    case value
    when nil, false then false
    when Hash then value.values.any? { |v| unknown?(v) }
    when Array then value.any? { |v| unknown?(v) }
    else true
    end
  end
end
