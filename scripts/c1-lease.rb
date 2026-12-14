# frozen_string_literal: true
require 'time'

# Pure selection contract for a future provider janitor. No cloud API or delete action.
module C1Lease
  module_function
  OWNER = 'vps-security-baseline-lab'

  def parse(value)
    return unless value.is_a?(String) && value.match?(/\A\d{8}t\d{6}z\z/)
    t = Time.strptime(value.sub(/z\z/, '+0000'), '%Y%m%dt%H%M%S%z').utc
    t if t.strftime('%Y%m%dt%H%M%Sz') == value
  rescue ArgumentError
    nil
  end

  def expired?(resource, now:, run_id:)
    return false unless run_id.is_a?(String) && run_id.match?(/\A[a-z0-9][a-z0-9-]{2,23}\z/)
    return false unless %w[server network firewall].include?(resource[:type])
    return false unless %w[hardened noncompliant].any? { |v| resource[:name] == "vps-lab-#{run_id}-#{v}" }
    labels = resource[:labels]
    return false unless labels.is_a?(Hash) && labels['owner'] == OWNER && labels['run_id'] == run_id
    created = parse(labels['created_at'])
    expiry = parse(labels['expires_at'])
    !!(created && expiry && expiry > created && expiry - created <= 7200 && expiry <= now)
  end
end
