# frozen_string_literal: true

require 'json'
require 'time'
require 'ipaddr'

# Structural/provenance checks belong to the Cinc evidence profile.
# Return only controlled reason categories; never interpolate collected values into reports.
module EvidenceContract
  module_function

  def timestamp(value)
    raise ArgumentError unless value.is_a?(String) &&
      value.match?(/\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\z/)
    Time.iso8601(value)
  end

  def address(value, family)
    raise ArgumentError unless value.is_a?(String) && !value.include?('/')
    ip = IPAddr.new(value)
    raise ArgumentError unless (family == 'ipv4' ? ip.ipv4? : ip.ipv6?)
    ip
  end

  def read(path, context)
    validate(JSON.parse(File.read(path)), context)
  rescue Errno::ENOENT
    :missing
  rescue JSON::ParserError, SystemCallError, ArgumentError, TypeError
    :error
  end

  # Context is a trusted operator/provisioning input, independently established
  # before collection; it is not populated from the envelope under examination.
  def validate(envelope, context)
    return :error unless envelope.is_a?(Hash) && envelope['schema_version'] == 1
    return :error unless envelope['collector'] == context.fetch('collector')
    return :error unless envelope['run_id'].is_a?(String) && !envelope['run_id'].empty?
    status = envelope['status']
    return :error unless %w[ok missing_credentials env_unavailable error].include?(status)
    return :error if status == 'error'

    collected = timestamp(envelope['collected_at'])
    started = timestamp(context.fetch('started_at'))
    now = timestamp(context.fetch('evaluated_at'))
    ttl = envelope['ttl_seconds']
    max_ttl = context.fetch('max_ttl_seconds')
    return :error unless ttl.is_a?(Integer) && ttl.positive? && max_ttl.is_a?(Integer) && max_ttl.positive? && now >= started
    return :error if collected > now

    identity = envelope['target_identity']
    scope = envelope['scope']
    return :error unless identity.is_a?(Hash) && scope.is_a?(Hash)
    expected_identity = context.fetch('target_identity')
    missing_identity = false
    expected_identity.each do |key, expected|
      if !identity.key?(key) || identity[key].nil?
        missing_identity = true
      elsif %w[public_ipv4 public_ipv6].include?(key)
        family = key.delete_prefix('public_')
        return :error unless address(identity[key], family) == address(expected, family)
      else
        return :error unless identity[key].class == expected.class && identity[key] == expected
      end
    end

    wanted = context.fetch('scope')
    # The expected destination and vantage are not taken from the collector.
    %w[family target vantage protocol].each do |key|
      next unless scope.key?(key)
      return :error unless scope[key].is_a?(String)
      equal = key == 'target' ? address(scope[key], wanted.fetch('family')) ==
                                address(wanted.fetch(key), wanted.fetch('family')) :
                                scope[key] == wanted.fetch(key)
      return :error unless equal
    end
    if scope.key?('ports')
      ports = scope['ports']
      return :error unless ports.is_a?(Array) && ports.all? { |p| p.is_a?(Integer) && p.between?(1, 65_535) } && ports.uniq == ports
    end
    return :error if scope.key?('complete') && ![true, false].include?(scope['complete'])
    return :error if envelope.key?('data') && !envelope['data'].is_a?(Hash)

    # A contradiction has already been checked, even for a stale envelope.
    return :missing if status != 'ok' || envelope['run_id'] != context.fetch('run_id') ||
      collected < started || now - collected > [ttl, max_ttl].min || missing_identity
    return :missing unless context.fetch('identity_binding_verified') == true
    return :missing unless %w[family target vantage protocol ports complete].all? { |key| scope.key?(key) }
    return :missing unless scope['complete'] && (wanted.fetch('ports') - scope['ports']).empty?
    return :missing unless envelope['data'].is_a?(Hash) && envelope['data'].key?('listener_exposed')
    return :error unless [true, false].include?(envelope['data']['listener_exposed'])

    :valid
  rescue ArgumentError, KeyError, TypeError, IPAddr::InvalidAddressError
    :error
  end
end

# InSpec evaluates control and library sources in separate contexts. Register
# the contract as a resource so controls do not depend on constant visibility.
if defined?(Inspec) && Inspec.respond_to?(:resource)
  class VpsEvidenceContractResource < Inspec.resource(1)
    name 'vps_evidence_contract'
    desc 'Validate the locally mounted, synthetic evidence envelope'

    def initialize(path, context)
      @path = path
      @context = context
    end

    def state
      EvidenceContract.read(@path, @context)
    end
  end
end
