# frozen_string_literal: true

require_relative 'production_config'

# Candidate observation for use inside the pinned SSH execution boundary.
# Matching metadata is not a signed attestation or proof against hostile root.
module ProductionHetznerIdentity
  module_function
  BASE = 'http://169.254.169.254/hetzner/v1/metadata/'.freeze
  FIELDS = { 'provider_server_id' => 'instance-id', 'public_ipv4' => 'public-ipv4' }.freeze
  UNAVAILABLE = [6, 7, 22, 28, 52, 55, 56, 126, 127].freeze
  MAX_BODY = 128

  # No config file, proxy, redirects, user-provided URL or credentials.
  # The caller must execute this fixed command on the authenticated target.
  def metadata_command(field)
    endpoint = FIELDS.fetch(field)
    "/usr/bin/curl -q --noproxy '*' --proto '=http' --connect-timeout 2 --max-time 4 --max-filesize #{MAX_BODY} --silent --fail --write-out '\\n%{http_code}' -- #{BASE}#{endpoint}"
  end

  def parse(field, result)
    code = result.exit_status
    return [:error, nil] unless code.is_a?(Integer)
    return [:missing, nil] if UNAVAILABLE.include?(code)
    return [:error, nil] unless code.eql?(0)
    raw = result.stdout
    return [:error, nil] unless raw.is_a?(String) && raw.ascii_only? && raw.bytesize.between?(5, MAX_BODY + 4)
    body, separator, status = raw.rpartition("\n")
    return [:error, nil] unless separator == "\n" && status == '200' && body.bytesize <= MAX_BODY
    # Allow only one final line ending; no whitespace, extra lines or labels.
    value = body.sub(/\r?\n\z/, '')
    case field
    when 'provider_server_id'
      return [:error, nil] unless value.match?(/\A[1-9][0-9]{0,19}\z/)
      [:valid, Integer(value, 10)]
    when 'public_ipv4'
      ip = ProductionConfig.ip(value)
      ip.ipv4? && ip.to_s == value ? [:valid, value] : [:error, nil]
    else
      [:error, nil]
    end
  rescue StandardError
    [:error, nil]
  end

  # The expected values originate in the trusted inventory and must also be
  # independently corroborated by admitted provider API evidence. Do not
  # pass a metadata response as the expected identity.
  def expected(target)
    raise ArgumentError unless target.fetch('provider') == 'hetzner'
    cloud = target.fetch('cloud')
    id = cloud.fetch('server_id')
    ip = ProductionConfig.ip(cloud.fetch('public_ipv4'))
    raise ArgumentError unless id.is_a?(Integer) && id.positive? && ip.ipv4?
    { 'provider_server_id' => id, 'public_ipv4' => ip.to_s.freeze }.freeze
  end

  # The callable is the trusted Cinc SSH command boundary, not an API for
  # accepting arbitrary reports. Evaluate both observations so a positive
  # contradiction cannot be hidden by another unavailable endpoint.
  def observe(target:, command:)
    wanted = expected(target)
    states = FIELDS.keys.map do |field|
      state, value = parse(field, command.call(metadata_command(field)))
      state == :valid && value != wanted.fetch(field) ? :error : state
    end
    return [:error, {}] if states.include?(:error)
    return [:missing, {}] if states.include?(:missing)
    [:valid, wanted]
  rescue StandardError
    [:error, {}]
  end
end
