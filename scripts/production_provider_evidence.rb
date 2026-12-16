# frozen_string_literal: true

require 'time'
require 'date'
require_relative 'production_config'
require_relative 'strict_json'

# Independent admission of provider observations, not a compliance verdict.
# Valid means fresh, matching, structurally complete provider facts only.
# It does not establish SSH-to-provider identity or API project attestation.
module ProductionProviderEvidence
  module_function
  MAX_BYTES = 16 * 1024 * 1024
  RUN_ID = /\A[a-zA-Z0-9-]{1,64}\z/
  COLLECTOR = { 'name' => 'hetzner-production', 'version' => '1' }.freeze

  def require_valid(condition)
    raise ArgumentError unless condition
  end

  def object(value, keys)
    require_valid(value.is_a?(Hash) && value.keys.sort == keys.sort)
    value
  end

  def timestamp(value)
    require_valid(value.is_a?(String) && value.match?(/\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z\z/))
    date = Date.iso8601(value[0, 10])
    time = Time.iso8601(value)
    require_valid(time.utc.to_date == date && time.strftime('%H:%M:%S') == value[11, 8])
    time
  end

  def positive_id?(value)
    value.is_a?(Integer) && value.positive?
  end

  def ttl?(value)
    value.is_a?(Integer) && value.between?(1, 300)
  end

  # Build before collection from the independently validated inventory.
  def context(target:, run_id:, started_at:, max_ttl_seconds: 60)
    require_valid(target.fetch('provider') == 'hetzner')
    cloud = target.fetch('cloud')
    id = cloud.fetch('server_id')
    ipv4 = ProductionConfig.ip(cloud.fetch('public_ipv4'))
    require_valid(positive_id?(id) && ipv4.ipv4?)
    raw_prefix = cloud.fetch('public_ipv6_prefix')
    raw_address = cloud.fetch('public_ipv6')
    require_valid(raw_prefix.nil? == raw_address.nil?)
    prefix = ProductionConfig.prefix(raw_prefix) unless raw_prefix.nil?
    require_valid(prefix.nil? || prefix.include?(ProductionConfig.ip(raw_address)))
    c = { 'run_id' => run_id, 'started_at' => started_at, 'max_ttl_seconds' => max_ttl_seconds,
          'target_identity' => { 'provider_server_id' => id, 'public_ipv4' => ipv4.to_s,
                                 'public_ipv6_prefix' => prefix && "#{prefix}/#{prefix.prefix}" } }
    validate_context(c)
    c
  end

  def validate_identity(identity)
    object(identity, %w[provider_server_id public_ipv4 public_ipv6_prefix])
    ipv4 = ProductionConfig.ip(identity.fetch('public_ipv4'))
    require_valid(positive_id?(identity['provider_server_id']) && ipv4.ipv4? && ipv4.to_s == identity['public_ipv4'])
    value = identity['public_ipv6_prefix']
    unless value.nil?
      prefix = ProductionConfig.prefix(value)
      require_valid(value == "#{prefix}/#{prefix.prefix}")
    end
  end

  def validate_context(c)
    object(c, %w[run_id started_at max_ttl_seconds target_identity])
    require_valid(ProductionConfig.matches(c['run_id'], RUN_ID) && ttl?(c['max_ttl_seconds']))
    validate_identity(c.fetch('target_identity'))
    timestamp(c.fetch('started_at'))
  end

  def validate_rule(rule)
    require_valid(rule.is_a?(Hash))
    direction = rule['direction']
    protocol = rule['protocol']
    require_valid(%w[in out].include?(direction) && %w[tcp udp icmp esp gre].include?(protocol))
    key = direction == 'in' ? 'source_ips' : 'destination_ips'
    object(rule, ['direction', 'protocol', 'port', key])
    port = rule['port']
    if %w[tcp udp].include?(protocol)
      require_valid(ProductionConfig.matches(port, /\A(?:any|[0-9]{1,5}(?:-[0-9]{1,5})?)\z/))
      unless port == 'any'
        ends = port.split('-').map { |p| Integer(p, 10) }
        require_valid(ends.all? { |p| ProductionConfig.port(p) } && ends.first <= ends.last)
      end
    else
      require_valid(port.nil?)
    end
    ranges = rule.fetch(key)
    require_valid(ranges.is_a?(Array) && ranges.size.between?(1, 256) && ranges.uniq == ranges)
    ranges.each do |range|
      require_valid(ProductionConfig.matches(range, /\A[0-9a-fA-F:.]+\/[0-9]{1,3}\z/))
      ip = IPAddr.new(range)
      require_valid(range == "#{ip}/#{ip.prefix}")
    end
  end

  def validate_data(data)
    firewalls = object(data, %w[firewalls]).fetch('firewalls')
    require_valid(firewalls.is_a?(Array) && firewalls.size <= 32)
    seen = []
    firewalls.each do |firewall|
      object(firewall, %w[id status rules])
      id = firewall['id']
      require_valid(positive_id?(id) && !seen.include?(id) && %w[applied pending].include?(firewall['status']))
      seen << id
      rules = firewall['rules']
      require_valid(rules.is_a?(Array) && rules.size <= 1000)
      rules.each { |rule| validate_rule(rule) }
    end
    firewalls
  end

  def classify(raw, context:, now: Time.now.utc)
    start = validate_context(context)
    require_valid(now.is_a?(Time) && now >= start)
    return [:missing, {}] if raw.nil?
    require_valid(raw.is_a?(String) && raw.bytesize.between?(1, MAX_BYTES))
    e = object(AuditStrictJSON.parse(raw), %w[schema_version collector run_id collected_at ttl_seconds status target_identity scope data])
    require_valid(e['schema_version'].eql?(1) && e['collector'] == COLLECTOR)
    require_valid(%w[ok missing_credentials env_unavailable error].include?(e['status']))
    return [:error, {}] if e['status'] == 'error'
    require_valid(ProductionConfig.matches(e['run_id'], RUN_ID) && ttl?(e['ttl_seconds']))
    collected = timestamp(e['collected_at'])
    require_valid(collected <= now)
    scope = object(e['scope'], %w[complete resource])
    require_valid([true, false].include?(scope['complete']) && scope['resource'] == 'server-firewalls')
    if e['status'] != 'ok'
      require_valid(scope['complete'] == false && e['target_identity'] == {} && e['data'] == {})
      return [:missing, {}]
    end
    validate_identity(e['target_identity'])
    # Contradictions and malformed facts outrank freshness failures.
    require_valid(e['target_identity'] == context.fetch('target_identity'))
    firewalls = validate_data(e['data'])
    return [:missing, {}] unless scope['complete'] && e['run_id'] == context['run_id'] &&
      collected >= start && now - collected <= [e['ttl_seconds'], context['max_ttl_seconds']].min &&
      firewalls.none? { |firewall| firewall['status'] == 'pending' }
    [:valid, e.fetch('data')]
  rescue ArgumentError, TypeError, KeyError, JSON::ParserError, ProductionConfig::Invalid
    [:error, {}]
  end

  def read(path, context:, now: Time.now.utc)
    validate_context(context)
    raw = File.open(path, File::RDONLY | File::NOFOLLOW | File::NONBLOCK) do |file|
      require_valid(file.stat.file? && file.stat.uid == Process.uid && (file.stat.mode & 0o077).zero? && file.stat.size.between?(1, MAX_BYTES))
      file.read(MAX_BYTES + 1)
    end
    classify(raw || '', context: context, now: now)
  rescue Errno::ENOENT
    classify(nil, context: context, now: now)
  rescue ArgumentError, TypeError, KeyError, SystemCallError, IOError, ProductionConfig::Invalid
    [:error, {}]
  end
end
