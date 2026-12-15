# frozen_string_literal: true
require 'time'
require 'date'
require_relative 'c1-lease'

# Pure planning contracts. Neither method contacts a provider, changes state,
# verifies an operator signature, or authorizes cloud apply.
module LabPreflight
  module_function
  TYPES = %w[server firewall network].freeze
  VARIANTS = %w[hardened noncompliant].freeze
  MAX_TTL = 7200
  MAX_APPROVAL_AGE = 900
  MAX_CLOCK_SKEW = 60
  REQUEST_KEYS = %w[run_id project_id image_id server_type location counts created_at expires_at public_ipv4 public_ipv6 external_probe backups estimated_cost_eur_micros quote_expires_at].sort.freeze
  APPROVAL_KEYS = %w[request approved_at maximum_cost_eur_micros].sort.freeze

  def timestamp(value)
    return unless value.is_a?(String) && value.match?(/\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\z/)
    Date.iso8601(value[0, 10])
    t = Time.iso8601(value).utc
    t if t.strftime('%Y-%m-%dT%H:%M:%SZ') == value
  rescue ArgumentError
    nil
  end

  def positive_id?(value)
    value.is_a?(Integer) && value.positive?
  end

  def valid_request?(request)
    return false unless request.is_a?(Hash) && request.keys.sort == REQUEST_KEYS
    r = request
    start, finish, quote = %w[created_at expires_at quote_expires_at].map { |k| timestamp(r[k]) }
    !!(r['run_id'].is_a?(String) && r['run_id'].match?(/\A[a-z0-9][a-z0-9-]{2,23}\z/) &&
      positive_id?(r['project_id']) && positive_id?(r['image_id']) &&
      r['server_type'] == 'cx23' && r['location'] == 'hel1' &&
      r['counts'] == {'server' => 2, 'network' => 2, 'subnet' => 2, 'firewall' => 2} &&
      r['counts'].values.all? { |n| n.is_a?(Integer) } &&
      %w[public_ipv4 public_ipv6 external_probe backups].all? { |k| r[k] == false } &&
      positive_id?(r['estimated_cost_eur_micros']) &&
      start && finish && quote && finish > start && finish - start <= MAX_TTL)
  rescue ArgumentError, TypeError
    false
  end

  def preflight(request:, approval:, now:)
    return 'invalid_request' unless valid_request?(request)
    return 'missing_approval' if approval.nil?
    return 'invalid_approval' unless approval.is_a?(Hash) && approval.keys.sort == APPROVAL_KEYS &&
      valid_request?(approval['request']) && approval['request'] == request &&
      positive_id?(approval['maximum_cost_eur_micros'])
    approved = timestamp(approval['approved_at'])
    start = timestamp(request['created_at'])
    finish = timestamp(request['expires_at'])
    quote = timestamp(request['quote_expires_at'])
    return 'invalid_approval_time' unless approved && approved <= now && now - approved <= MAX_APPROVAL_AGE
    return 'invalid_lease_time' unless start <= now && now - start <= MAX_CLOCK_SKEW && now < finish
    return 'expired_quote' unless quote > now
    return 'budget_exceeded' if request['estimated_cost_eur_micros'] > approval['maximum_cost_eur_micros']
    'private_plan_only'
  end

  # A trusted ledger comes from this run's provisioning executor, not the
  # candidate resource listing. The listing must be complete and fresh.
  def cleanup_plan(request:, ledger:, inventory:, now:, expired_only:)
    return {status: 'blocked', actions: []} unless valid_request?(request) &&
      ledger.is_a?(Array) && inventory.is_a?(Hash) && inventory.keys.sort == %w[complete observed_at project_id resources] &&
      inventory['complete'] == true && inventory['project_id'].is_a?(Integer) &&
      inventory['project_id'] == request['project_id'] && inventory['resources'].is_a?(Array) &&
      [true, false].include?(expired_only)
    observed = timestamp(inventory['observed_at'])
    return {status: 'blocked', actions: []} unless observed && observed <= now && now - observed <= MAX_CLOCK_SKEW
    return {status: 'not_expired', actions: []} if expired_only && now < timestamp(request['expires_at'])
    expected_names = VARIANTS.map { |v| "vps-lab-#{request['run_id']}-#{v}" }
    key = ->(r) { [r['type'], r['id']] }
    valid_entry = ->(r) {
      r.is_a?(Hash) && r.keys.sort == %w[id name type] && TYPES.include?(r['type']) &&
        positive_id?(r['id']) && expected_names.include?(r['name'])
    }
    return {status: 'blocked', actions: []} unless ledger.all?(&valid_entry) &&
      ledger.map(&key).uniq.size == ledger.size &&
      ledger.map { |r| [r['type'], r['name']] }.uniq.size == ledger.size &&
      ledger.size <= 6
    rows = inventory['resources']
    return {status: 'blocked', actions: []} unless rows.all? { |r|
      r.is_a?(Hash) && r.keys.sort == %w[id labels name type] && positive_id?(r['id']) &&
        r['type'].is_a?(String) && r['name'].is_a?(String) && r['labels'].is_a?(Hash)
    } && rows.map(&key).uniq.size == rows.size
    # A suspicious matching name, label or known ID blocks the entire plan.
    by_id = ledger.to_h { |r| [key.call(r), r] }
    candidates = rows.select { |r|
      by_id.key?(key.call(r)) || expected_names.include?(r['name']) ||
        r['labels']['run_id'] == request['run_id']
    }
    created = timestamp(request['created_at']).strftime('%Y%m%dt%H%M%Sz')
    expiry = timestamp(request['expires_at']).strftime('%Y%m%dt%H%M%Sz')
    return {status: 'blocked', actions: []} unless candidates.all? { |r|
      expected = by_id[key.call(r)]
      expected && expected['name'] == r['name'] &&
        r['labels']['owner'] == C1Lease::OWNER && r['labels']['run_id'] == request['run_id'] &&
        r['labels']['created_at'] == created && r['labels']['expires_at'] == expiry
    }
    actions = candidates.sort_by { |r| [TYPES.index(r['type']), r['id']] }.map { |r| r.slice('type', 'id', 'name') }
    {status: actions.empty? ? 'zero_owned_resources' : 'cleanup_plan_only', actions: actions}
  rescue ArgumentError, TypeError, KeyError
    {status: 'blocked', actions: []}
  end
end
