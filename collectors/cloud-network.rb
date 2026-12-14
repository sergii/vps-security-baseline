# frozen_string_literal: true
require 'json'
require 'net/http'
require 'ipaddr'
require 'time'
require 'rexml/document'
require 'openssl'

# Technical observations only. No security verdicts. Fixture transport is
# restricted to loopback. The HTTPS read transport has no live CI entrypoint.
module CloudNetwork
  module_function
  LIMIT = 1_048_576

  # Do not subclass Hash: newer JSON C parsers can insert directly into
  # Hash subclasses without invoking an overridden []= method.
  class StrictObject
    attr_reader :fields

    def initialize
      @fields = {}
    end

    def []=(key, value)
      raise JSON::ParserError, 'duplicate JSON field' if @fields.key?(key)
      @fields[key] = value
    end

    def self.unwrap(value)
      case value
      when StrictObject then value.fields.transform_values { |v| unwrap(v) }
      when Array then value.map { |v| unwrap(v) }
      else value
      end
    end

    # Probe the actual parser, not a guessed gem version. New JSON gems
    # deduplicate before object_class callbacks, older ones may ignore the
    # native option. The legacy insertion hook is allowed only if it works.
    def self.rejects_duplicates?(parser)
      samples = ['{"x":1,"x":2}', '{"outer":[{"x":1,"\\u0078":2}]}']
      samples.all? do |sample|
        begin
          parser.call(sample)
          false
        rescue JSON::ParserError
          true
        end
      end && parser.call('{"x":1,"nested":{"x":2}}') == { 'x' => 1, 'nested' => { 'x' => 2 } }
    end

    def self.parser
      @parser ||= begin
        native = ->(text) { JSON.parse(text, allow_duplicate_key: false, create_additions: false) }
        legacy = ->(text) { unwrap(JSON.parse(text, object_class: self, create_additions: false)) }
        if rejects_duplicates?(native)
          native
        elsif rejects_duplicates?(legacy)
          legacy
        else
          raise JSON::ParserError, 'strict JSON parser unavailable'
        end
      end
    end

    def self.parse(text)
      parser.call(text)
    end
  end

  def ip(value, family)
    raise ArgumentError unless value.is_a?(String) && value.match?(/\A[0-9a-fA-F:.]+\z/)
    result = IPAddr.new(value)
    raise ArgumentError unless family == 'ipv4' ? result.ipv4? : result.ipv6?
    result.to_s
  end

  def envelope(context, status:, data: {}, identity: {}, complete: false, collected_at: Time.now.utc.iso8601(6))
    { 'schema_version' => 1, 'collector' => context.fetch('collector'),
      'run_id' => context.fetch('run_id'), 'collected_at' => collected_at,
      'ttl_seconds' => context.fetch('max_ttl_seconds'), 'status' => status,
      'target_identity' => identity, 'scope' => context.fetch('scope').merge('complete' => complete),
      'data' => data }
  end

  class Denied < StandardError; end
  def get_json(port, path, token)
    raise ArgumentError unless port.nil? || (port.is_a?(Integer) && port.between?(1, 65535))
    raise ArgumentError unless path.match?(%r{\A/v1/(servers|firewalls)/[1-9][0-9]*\z})
    # nil selects the fixed production HTTPS endpoint, never an arbitrary URL.
    # Integer selects only the loopback fixture transport.
    http = Net::HTTP.new(port.nil? ? 'api.hetzner.cloud' : '127.0.0.1', port || 443, nil)
    if port.nil?
      http.use_ssl = true
      http.verify_mode = OpenSSL::SSL::VERIFY_PEER
    end
    http.open_timeout = 3
    http.read_timeout = 3
    request = Net::HTTP::Get.new(path)
    request['Authorization'] = "Bearer #{token}"
    body = +''
    http.start do |session|
      session.request(request) do |response|
        raise Denied if %w[401 403].include?(response.code)
        raise ArgumentError unless response.code == '200'
        response.read_body do |chunk|
          body << chunk
          raise ArgumentError if body.bytesize > LIMIT
        end
      end
    end
    StrictObject.parse(body)
  end

  def provider(context, port, token)
    return envelope(context, status: 'missing_credentials') if token.nil? || token.empty?
    expected = context.fetch('target_identity')
    id = expected.fetch('provider_server_id')
    guard = context.fetch('scope').fetch('guard_id')
    raise ArgumentError unless [id, guard].all? { |n| n.is_a?(Integer) && n.positive? }
    server = get_json(port, "/v1/servers/#{id}", token).fetch('server')
    raise ArgumentError unless server.fetch('id').is_a?(Integer) && server['id'] == id
    net = server.fetch('public_net')
    raise ArgumentError unless ip(net.fetch('ipv4').fetch('ip'), 'ipv4') == ip(expected.fetch('public_ipv4'), 'ipv4')
    # Hetzner returns an IPv6 prefix; compare exact expected assigned prefix.
    prefix = net.fetch('ipv6').fetch('ip')
    wanted = expected.fetch('public_ipv6_prefix')
    raise ArgumentError unless prefix.is_a?(String) && prefix.match?(/\A[0-9a-fA-F:]+\/[0-9]{1,3}\z/)
    actual_prefix = IPAddr.new(prefix)
    expected_prefix = IPAddr.new(wanted)
    raise ArgumentError unless actual_prefix.ipv6? && actual_prefix == expected_prefix && actual_prefix.prefix == expected_prefix.prefix
    attachments = net.fetch('firewalls')
    raise ArgumentError unless attachments.is_a?(Array) && attachments.size <= 32
    facts = attachments.map do |a|
      raise ArgumentError unless a['id'].is_a?(Integer) && a['id'].positive? && %w[applied pending].include?(a['status'])
      { 'id' => a['id'], 'status' => a['status'] }
    end
    raise ArgumentError unless facts.map { |a| a['id'] }.uniq.size == facts.size
    rules = nil
    if facts.any? { |a| a['id'] == guard }
      firewall = get_json(port, "/v1/firewalls/#{guard}", token).fetch('firewall')
      raise ArgumentError unless firewall['id'] == guard
      raw = firewall.fetch('rules')
      raise ArgumentError unless raw.is_a?(Array) && raw.size <= 1000 && raw.all? { |r| r.is_a?(Hash) && %w[in out].include?(r['direction']) }
      rules = raw.count { |r| r['direction'] == 'in' }
    end
    identity = { 'provider_server_id' => id, 'public_ipv4' => ip(net['ipv4']['ip'], 'ipv4'), 'public_ipv6_prefix' => "#{actual_prefix}/#{actual_prefix.prefix}" }
    envelope(context, status: 'ok', identity: identity, complete: true,
      data: { 'attachments' => facts, 'guard_ingress_count' => rules })
  rescue Denied
    envelope(context, status: 'missing_credentials')
  rescue StandardError
    envelope(context, status: 'error')
  end

  # Parse explicit port observations only. Aggregated extraports are not
  # silently expanded; omitted ports remain unknown.
  def nmap(context, xml, exit_code, collected_at: Time.now.utc.iso8601(6), unavailable: false)
    return envelope(context, status: 'env_unavailable', collected_at: collected_at) if unavailable == true && exit_code != 0
    return envelope(context, status: 'error', collected_at: collected_at) unless exit_code == 0
    raise ArgumentError unless xml.bytesize <= LIMIT && !xml.match?(/<!ENTITY/i)
    raise ArgumentError if xml.gsub(/<!DOCTYPE\s+nmaprun\s*>/, '').match?(/<!DOCTYPE/i)
    doc = REXML::Document.new(xml)
    root = doc.root
    raise ArgumentError unless root&.name == 'nmaprun' && root.attributes['scanner'] == 'nmap'
    raise ArgumentError unless root.elements['runstats/finished']&.attributes&.[]('exit') == 'success'
    scope = context.fetch('scope')
    hosts = root.get_elements('host')
    raise ArgumentError unless hosts.size == 1
    host = hosts.first
    family = scope.fetch('family')
    addresses = host.get_elements('address').select { |a| a.attributes['addrtype'] == family }
    raise ArgumentError unless addresses.size == 1
    actual = ip(addresses.first.attributes['addr'], family)
    raise ArgumentError unless actual == ip(scope.fetch('target'), family)
    raise ArgumentError unless host.elements['status']&.attributes&.[]('state') == 'up'
    wanted = scope.fetch('ports')
    raise ArgumentError unless wanted.is_a?(Array) && wanted.size.between?(1, 64) && wanted.uniq == wanted && wanted.all? { |p| p.is_a?(Integer) && p.between?(1, 65535) }
    scan = root.get_elements('scaninfo')
    raise ArgumentError unless scan.size == 1 && scan.first.attributes['protocol'] == 'tcp' && scan.first.attributes['type'] == 'connect'
    services = scan.first.attributes['services'].to_s.split(',').flat_map do |part|
      raise ArgumentError unless part.match?(/\A\d{1,5}(?:-\d{1,5})?\z/)
      ends = part.split('-').map { |p| Integer(p, 10) }
      first, last = ends.first, ends.last
      raise ArgumentError unless first.between?(1, 65535) && last.between?(first, 65535) && last - first < 64
      (first..last).to_a
    end
    raise ArgumentError unless services.sort == wanted.sort && scan.first.attributes['numservices'].to_s == wanted.size.to_s
    observed = {}
    host.get_elements('ports/port').each do |p|
      raise ArgumentError unless p.attributes['protocol'] == 'tcp' && p.attributes['portid'].to_s.match?(/\A\d+\z/)
      number = Integer(p.attributes['portid'], 10)
      raise ArgumentError unless wanted.include?(number) && !observed.key?(number.to_s)
      state = p.elements['state']&.attributes&.[]('state')
      raise ArgumentError unless %w[open closed filtered unfiltered open|filtered closed|filtered].include?(state)
      observed[number.to_s] = state
    end
    # No hostname, service banner, script output or raw XML is persisted.
    envelope(context, status: 'ok', identity: { 'scan_address' => actual }, complete: true,
      data: { 'ports' => observed }, collected_at: collected_at)
  rescue StandardError
    envelope(context, status: 'error')
  end
end
