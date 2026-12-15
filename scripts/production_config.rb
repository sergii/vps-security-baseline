# frozen_string_literal: true

require 'yaml'
require 'ipaddr'

# Versioned operator configuration, not evidence or a policy verdict.
module ProductionConfig
  class Invalid < StandardError; end
  MAX_BYTES = 128 * 1024
  ID = /\A[a-z][a-z0-9-]{0,62}\z/
  USER = /\A[a-z_][a-z0-9_-]{0,31}\z/
  HOST = /\A[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}\z/
  FINGERPRINT = /\ASHA256:[A-Za-z0-9+\/]{43}\z/
  module_function

  def require_valid(condition)
    raise Invalid, 'invalid production configuration' unless condition
  end

  def object(value, keys)
    require_valid(value.is_a?(Hash) && value.keys.all? { |k| k.is_a?(String) } && value.keys.sort == keys.sort)
    value
  end

  # Reject ambiguous mappings before safe_load can collapse duplicates.
  def inspect_yaml(node, depth = 0)
    require_valid(depth <= 20 && !node.is_a?(Psych::Nodes::Alias))
    require_valid(!node.respond_to?(:anchor) || node.anchor.nil?)
    require_valid(!node.respond_to?(:tag) || node.tag.nil?)
    if node.is_a?(Psych::Nodes::Mapping)
      keys = node.children.each_slice(2).map do |key, _|
        require_valid(key.is_a?(Psych::Nodes::Scalar) && key.value != '<<')
        key.value
      end
      require_valid(keys.uniq == keys)
    end
    Array(node.children).each { |child| inspect_yaml(child, depth + 1) }
  end

  def load_yaml(path)
    raw = File.open(path, File::RDONLY | File::NOFOLLOW | File::NONBLOCK) do |f|
      require_valid(f.stat.file? && f.stat.size <= MAX_BYTES)
      f.read(MAX_BYTES + 1)
    end
    require_valid(raw.bytesize <= MAX_BYTES)
    ast = Psych.parse_stream(raw)
    require_valid(ast.children.size == 1)
    inspect_yaml(ast)
    YAML.safe_load(raw, permitted_classes: [], permitted_symbols: [], aliases: false)
  rescue Psych::Exception, SystemCallError, IOError, ArgumentError, TypeError
    raise Invalid, 'invalid production configuration', cause: nil
  end

  def ip(value)
    require_valid(value.is_a?(String) && value.match?(/\A[0-9a-fA-F:.]+\z/))
    IPAddr.new(value)
  rescue IPAddr::InvalidAddressError, IPAddr::AddressFamilyError
    raise Invalid, 'invalid production configuration', cause: nil
  end

  def prefix(value)
    require_valid(value.is_a?(String) && value.match?(/\A[0-9a-fA-F:]+\/[0-9]{1,3}\z/))
    result = IPAddr.new(value)
    require_valid(result.ipv6? && result.prefix.positive? && result == ip(value.split('/').first))
    result
  rescue ArgumentError
    raise Invalid, 'invalid production configuration', cause: nil
  end

  def matches(value, pattern)
    value.is_a?(String) && pattern.match?(value)
  end

  def port(value)
    value.is_a?(Integer) && value.between?(1, 65535)
  end

  def mapping(value)
    require_valid(value.is_a?(Hash) && value.size.between?(1, 1000) && value.keys.all? { |k| matches(k, ID) })
    value
  end

  def load(inventory_path:, policy_path:)
    inventory = object(load_yaml(inventory_path), %w[schema_version targets])
    policies = object(load_yaml(policy_path), %w[schema_version policies])
    require_valid(inventory['schema_version'].eql?(1) && policies['schema_version'].eql?(1))
    targets = mapping(inventory['targets'])
    rules = mapping(policies['policies'])
    rules.each_value do |policy|
      object(policy, %w[ssh_contexts allowed_public_tcp_ports])
      ports = policy['allowed_public_tcp_ports']
      require_valid(ports.is_a?(Array) && ports.size <= 65535 && ports.all? { |p| port(p) } && ports.uniq == ports)
      contexts = policy['ssh_contexts']
      require_valid(contexts.is_a?(Array) && contexts.size.between?(1, 16) && contexts.uniq == contexts)
      contexts.each do |context|
        object(context, %w[user host addr laddr lport])
        require_valid(matches(context['user'], USER) && matches(context['host'], HOST) && port(context['lport']))
        ip(context['addr']); ip(context['laddr'])
      end
      require_valid(contexts.any? { |c| c['user'] == 'root' })
    end
    targets.each_value do |target|
      object(target, %w[provider ssh cloud policy])
      require_valid(target['provider'] == 'hetzner' && rules.key?(target['policy']))
      ssh = object(target['ssh'], %w[host user port host_key_fingerprint])
      require_valid(matches(ssh['user'], USER) && ssh['user'] != 'root' && port(ssh['port']) && matches(ssh['host_key_fingerprint'], FINGERPRINT))
      host = ssh['host']
      if !matches(host, HOST) || host.match?(/\A[0-9.]+\z/)
        ip(host)
      end
      cloud = object(target['cloud'], %w[project_id server_id public_ipv4 public_ipv6 public_ipv6_prefix])
      require_valid(%w[project_id server_id].all? { |k| cloud[k].is_a?(Integer) && cloud[k].positive? })
      require_valid(ip(cloud['public_ipv4']).ipv4?)
      require_valid(cloud['public_ipv6'].nil? == cloud['public_ipv6_prefix'].nil?)
      unless cloud['public_ipv6'].nil?
        address = ip(cloud['public_ipv6'])
        require_valid(address.ipv6? && prefix(cloud['public_ipv6_prefix']).include?(address))
      end
      contexts = rules.fetch(target['policy'])['ssh_contexts']
      require_valid([ssh['user'], 'root'].all? { |user| contexts.any? { |c| c['user'] == user && c['lport'] == ssh['port'] } })
    end
    { 'targets' => targets, 'policies' => rules }
  end
end
