# frozen_string_literal: true
require 'net/http'
require 'openssl'
require 'digest'
require 'timeout'
require 'time'
require_relative 'strict_json'

# Read-only discovery of the three resource types owned by the private lab.
# Project binding is independently provisioned by a trusted operator; the
# API's list response does not authenticate the numeric project ID.
module HetznerInventory
  module_function
  TYPES = %w[server firewall network].freeze
  PER_PAGE = 50
  MAX_PAGES = 10
  MAX_BYTES = 1024 * 1024
  LABELS = %w[owner run_id created_at expires_at variant].freeze
  class Unavailable < StandardError; end

  def read(project_id:, token:, trusted_binding:, fixture_port: nil)
    return {status: 'missing_credentials'} unless token.is_a?(String) && !token.empty?
    return {status: 'error'} unless project_id.is_a?(Integer) && project_id.positive? &&
      token.match?(/\A[A-Za-z0-9]{64}\z/) &&
      trusted_binding.is_a?(Hash) && trusted_binding.keys.sort == %w[project_id token_sha256] &&
      trusted_binding['project_id'].is_a?(Integer) && trusted_binding['project_id'] == project_id &&
      trusted_binding['token_sha256'] == Digest::SHA256.hexdigest(token)
    return {status: 'error'} unless fixture_port.nil? || (fixture_port.is_a?(Integer) && fixture_port.between?(1, 65535))
    resources = Timeout.timeout(20) do
      TYPES.flat_map { |type| collect(type, token, fixture_port) }
    end
    {status: 'ok', inventory: {'complete' => true, 'project_id' => project_id,
      'observed_at' => Time.now.utc.iso8601, 'resources' => resources}}
  rescue Unavailable, Timeout::Error, Net::OpenTimeout, Net::ReadTimeout, SocketError, SystemCallError, IOError, EOFError
    {status: 'unavailable'}
  rescue JSON::ParserError, ArgumentError, TypeError, KeyError, OpenSSL::SSL::SSLError, Net::HTTPBadResponse, Net::ProtocolError
    {status: 'error'}
  end

  def get(path, token, fixture_port)
    # Fixed HTTPS destination, no proxy, no redirects, no arbitrary URL.
    http = Net::HTTP.new(fixture_port ? '127.0.0.1' : 'api.hetzner.cloud', fixture_port || 443, nil)
    unless fixture_port
      http.use_ssl = true
      http.verify_mode = OpenSSL::SSL::VERIFY_PEER
    end
    http.open_timeout = http.read_timeout = http.write_timeout = 3
    http.max_retries = 0
    request = Net::HTTP::Get.new(path, {'Authorization' => "Bearer #{token}", 'Accept' => 'application/json'})
    raw = +''
    http.start do |connection|
      connection.request(request) do |response|
        raise Unavailable if %w[401 403 429 500 502 503 504].include?(response.code)
        raise ArgumentError unless response.code == '200'
        response.read_body do |chunk|
          raise ArgumentError if raw.bytesize + chunk.bytesize > MAX_BYTES
          raw << chunk
        end
      end
    end
    AuditStrictJSON.parse(raw)
  end

  def collect(type, token, port)
    raise ArgumentError unless TYPES.include?(type)
    plural = "#{type}s"
    rows = []
    seen = {}
    total = nil
    1.upto(MAX_PAGES) do |page|
      payload = get("/v1/#{plural}?page=#{page}&per_page=#{PER_PAGE}", token, port)
      raise ArgumentError unless payload.is_a?(Hash) && payload[plural].is_a?(Array) &&
        payload['meta'].is_a?(Hash) && payload['meta']['pagination'].is_a?(Hash)
      batch = payload[plural]
      meta = payload['meta']['pagination']
      count = meta['total_entries']
      # Unknown totals are allowed by the API, but not sufficient for this
      # conservative cleanup contract. Never infer completeness.
      raise Unavailable if count.nil?
      raise ArgumentError unless count.is_a?(Integer) && count.between?(0, MAX_PAGES * PER_PAGE)
      total ||= count
      last = [(total + PER_PAGE - 1) / PER_PAGE, 1].max
      raise ArgumentError unless count == total && meta['page'].is_a?(Integer) && meta['page'] == page &&
        meta['per_page'].is_a?(Integer) && meta['per_page'] == PER_PAGE && page <= last &&
        meta.key?('previous_page') && meta.key?('next_page') && meta.key?('last_page') &&
        meta['previous_page'].eql?(page == 1 ? nil : page - 1) &&
        meta['next_page'].eql?(page == last ? nil : page + 1) &&
        meta['last_page'].eql?(last) &&
        batch.size == [PER_PAGE, total - (page - 1) * PER_PAGE].min
      batch.each do |item|
        raise ArgumentError unless item.is_a?(Hash) && item['id'].is_a?(Integer) && item['id'].positive? &&
          item['name'].is_a?(String) && item['name'].bytesize.between?(1, 255) &&
          item['labels'].is_a?(Hash) && !seen.key?(item['id'])
        seen[item['id']] = true
        labels = item['labels'].slice(*LABELS)
        raise ArgumentError unless labels.values.all? { |value| value.is_a?(String) && value.bytesize <= 63 }
        rows << {'type' => type, 'id' => item['id'], 'name' => item['name'], 'labels' => labels}
      end
      return rows if page == last && rows.size == total
    end
    raise Unavailable
  end
end
