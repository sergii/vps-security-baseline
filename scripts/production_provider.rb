# frozen_string_literal: true
require 'digest'
require 'time'
require 'timeout'
require 'socket'
require_relative 'production_config'

module ProductionProviders
  class Unavailable < StandardError; end
  class Adapter
    def collect(**)
      raise Unavailable, 'production provider collector unavailable'
    end
  end

  # The existing HetznerInventory transport owns bounded, strict JSON GETs to
  # the fixed HTTPS API. Injection is for unit tests only, never CLI input.
  class Hetzner < Adapter
    def initialize(transport: nil)
      @transport = transport || lambda do |path, token|
        require_relative 'hetzner_inventory'
        HetznerInventory.get(path, token, nil)
      end
    end

    def collect(target:, run_id:, token:, trusted_binding:, ttl_seconds: 60)
      ProductionConfig.require_valid(run_id.is_a?(String) && run_id.match?(/\A[a-zA-Z0-9-]{1,64}\z/) && ttl_seconds.is_a?(Integer) && ttl_seconds.between?(1, 300))
      cloud = target.fetch('cloud')
      id = cloud.fetch('server_id')
      ProductionConfig.require_valid(target['provider'] == 'hetzner' && id.is_a?(Integer) && id.positive?)
      return envelope(run_id, ttl_seconds, 'missing_credentials') if token.nil? || token == ''
      ProductionConfig.require_valid(token.is_a?(String) && token.match?(/\A[A-Za-z0-9]{64}\z/))
      ProductionConfig.object(trusted_binding, %w[project_id token_sha256])
      project = cloud.fetch('project_id')
      ProductionConfig.require_valid(project.is_a?(Integer) && project.positive? && trusted_binding['project_id'].eql?(project) && trusted_binding['token_sha256'] == Digest::SHA256.hexdigest(token))
      # The binding is operator-provisioned, not a claim that the API
      # independently authenticates a numeric project ID.
      identity, facts = Timeout.timeout(20) { observe(cloud, token) }
      envelope(run_id, ttl_seconds, 'ok', identity, facts)
    rescue ProductionConfig::Invalid, KeyError, TypeError, ArgumentError
      envelope(run_id, ttl_seconds, 'error')
    rescue Timeout::Error, SystemCallError, IOError, SocketError
      envelope(run_id, ttl_seconds, 'env_unavailable')
    rescue StandardError => e
      status = defined?(HetznerInventory::Unavailable) && e.is_a?(HetznerInventory::Unavailable) ? 'env_unavailable' : 'error'
      envelope(run_id, ttl_seconds, status)
    end

    private

    def observe(cloud, token)
      id = cloud.fetch('server_id')
      server = @transport.call("/v1/servers/#{id}", token).fetch('server')
      ProductionConfig.require_valid(server.fetch('id').eql?(id))
      net = server.fetch('public_net')
      ipv4 = ProductionConfig.ip(net.fetch('ipv4').fetch('ip'))
      ProductionConfig.require_valid(ipv4.ipv4? && ipv4 == ProductionConfig.ip(cloud.fetch('public_ipv4')))
      raw6 = net.fetch('ipv6')
      prefix = raw6.nil? ? nil : ProductionConfig.prefix(raw6.fetch('ip'))
      expected = cloud.fetch('public_ipv6_prefix')
      ProductionConfig.require_valid(prefix.nil? == expected.nil?)
      if prefix
        wanted = ProductionConfig.prefix(expected)
        ProductionConfig.require_valid(prefix == wanted && prefix.prefix == wanted.prefix && prefix.include?(ProductionConfig.ip(cloud.fetch('public_ipv6'))))
      end
      attachments = net.fetch('firewalls')
      ProductionConfig.require_valid(attachments.is_a?(Array) && attachments.size <= 32)
      seen = []
      facts = attachments.map do |a|
        fid = a.fetch('id')
        status = a.fetch('status')
        ProductionConfig.require_valid(fid.is_a?(Integer) && fid.positive? && !seen.include?(fid) && %w[applied pending].include?(status))
        seen << fid
        firewall = @transport.call("/v1/firewalls/#{fid}", token).fetch('firewall')
        ProductionConfig.require_valid(firewall.fetch('id').eql?(fid))
        rules = firewall.fetch('rules')
        ProductionConfig.require_valid(rules.is_a?(Array) && rules.size <= 1000)
        {'id'=>fid, 'status'=>status, 'rules'=>rules.map { |rule| project_rule(rule) }}
      end
      [{'provider_server_id'=>id, 'public_ipv4'=>ipv4.to_s, 'public_ipv6_prefix'=>prefix && "#{prefix}/#{prefix.prefix}"}, {'firewalls'=>facts.sort_by { |f| f['id'] }}]
    end

    def project_rule(rule)
      direction = rule.fetch('direction'); protocol = rule.fetch('protocol')
      ProductionConfig.require_valid(%w[in out].include?(direction) && %w[tcp udp icmp esp gre].include?(protocol))
      port = rule['port']
      if %w[tcp udp].include?(protocol)
        ProductionConfig.require_valid(port.is_a?(String) && port.match?(/\A(?:any|[0-9]{1,5}(?:-[0-9]{1,5})?)\z/))
        unless port == 'any'
          ends = port.split('-').map { |p| Integer(p, 10) }
          ProductionConfig.require_valid(ends.all? { |p| ProductionConfig.port(p) } && ends.first <= ends.last)
        end
      else
        ProductionConfig.require_valid(port.nil?)
      end
      key = direction == 'in' ? 'source_ips' : 'destination_ips'
      ips = rule.fetch(key)
      ProductionConfig.require_valid(ips.is_a?(Array) && ips.size.between?(1, 256))
      ranges = ips.map do |ip|
        ProductionConfig.require_valid(ip.is_a?(String) && ip.match?(/\A[0-9a-fA-F:.]+\/[0-9]{1,3}\z/))
        parsed = IPAddr.new(ip)
        "#{parsed}/#{parsed.prefix}"
      end
      {'direction'=>direction, 'protocol'=>protocol, 'port'=>port, key=>ranges.sort.uniq}
    end

    def envelope(run_id, ttl, status, identity = {}, facts = {})
      {'schema_version'=>1, 'collector'=>{'name'=>'hetzner-production', 'version'=>'1'}, 'run_id'=>(run_id if run_id.is_a?(String) && run_id.match?(/\A[a-zA-Z0-9-]{1,64}\z/)),
       'collected_at'=>Time.now.utc.iso8601(6), 'ttl_seconds'=>(ttl if ttl.is_a?(Integer) && ttl.between?(1, 300)), 'status'=>status,
       'target_identity'=>identity, 'scope'=>{'complete'=>status == 'ok', 'resource'=>'server-firewalls'}, 'data'=>facts}
    end
  end

  module_function
  def resolve(provider)
    raise Unavailable, 'production provider adapter unavailable' unless provider == 'hetzner'
    Hetzner.new
  end
end
