# frozen_string_literal: true
require 'ipaddr'
require 'time'
require 'date'

# The descriptor is prepared by the trusted fixture manager before collection.
# These observations are projected by that manager, not assertions of trust
# supplied by an arbitrary remote target. This contract is private-lab only.
module IdentityContract
  module_function
  LAYERS = %w[ssh docker provider network].freeze
  FIELDS = {
    'ssh' => %w[endpoint fingerprint instance_id],
    'docker' => %w[instance_id private_ipv4],
    'provider' => %w[private_ipv4 server_id],
    'network' => %w[private_ipv4 vantage]
  }.freeze
  def timestamp(value)
    raise ArgumentError unless value.is_a?(String) && value.match?(/\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z\z/)
    date = Date.iso8601(value[0, 10])
    t = Time.iso8601(value)
    raise ArgumentError unless t.utc.to_date == date && t.strftime('%H:%M:%S') == value[11, 8]
    t
  end

  def private_ipv4?(value)
    return false unless value.is_a?(String) && value.match?(/\A[0-9.]+\z/)
    ip = IPAddr.new(value)
    ip.ipv4? && ip.to_s == value && ip.private?
  rescue ArgumentError
    false
  end

  def valid_descriptor?(d)
    d.is_a?(Hash) && d.keys.sort == %w[fingerprint instance_id private_ipv4 run_id scope server_id started_at ttl_seconds] &&
      d['scope'] == 'private-lab' && d['run_id'].is_a?(String) && d['run_id'].match?(/\A[0-9a-f]{24}\z/) &&
      d['instance_id'].is_a?(String) && d['instance_id'].match?(/\A[0-9a-f]{64}\z/) &&
      d['fingerprint'].is_a?(String) && d['fingerprint'].match?(/\ASHA256:[A-Za-z0-9+\/]{43}\z/) &&
      private_ipv4?(d['private_ipv4']) && d['server_id'].is_a?(Integer) && d['server_id'].positive? &&
      d['ttl_seconds'].is_a?(Integer) && d['ttl_seconds'].between?(1, 300) && !!timestamp(d['started_at'])
  rescue ArgumentError
    false
  end

  def expected(d, layer)
    case layer
    when 'ssh' then { 'endpoint' => d['private_ipv4'], 'fingerprint' => d['fingerprint'], 'instance_id' => d['instance_id'] }
    when 'docker' then d.slice('instance_id', 'private_ipv4')
    when 'provider' then d.slice('server_id', 'private_ipv4')
    when 'network' then { 'private_ipv4' => d['private_ipv4'], 'vantage' => 'private-runner' }
    end
  end

  def classify(d, layer, e, now: Time.now.utc)
    return :error unless valid_descriptor?(d) && LAYERS.include?(layer) && now >= timestamp(d['started_at'])
    return :missing if e.nil?
    return :error unless e.is_a?(Hash) && e.keys.sort == %w[collected_at facts layer run_id status] &&
      e['layer'] == layer && e['run_id'].is_a?(String) && %w[ok unavailable error].include?(e['status']) && e['facts'].is_a?(Hash)
    collected = timestamp(e['collected_at'])
    return :error if collected > now || e['status'] == 'error'
    return :error unless e['facts'].keys.all? { |k| FIELDS.fetch(layer).include?(k) }
    wanted = expected(d, layer)
    # A positive contradiction is an error even when the evidence is stale.
    return :error unless e['facts'].all? { |k, v| v.class == wanted[k].class && v == wanted[k] }
    return :missing unless e['status'] == 'ok' && e['facts'] == wanted && e['run_id'] == d['run_id'] &&
      collected >= timestamp(d['started_at']) && now - collected <= d['ttl_seconds']
    :valid
  rescue ArgumentError, TypeError, KeyError
    :error
  end
end
