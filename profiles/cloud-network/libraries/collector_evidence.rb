# frozen_string_literal: true
require 'json'
require 'time'
require 'date'

# The trusted context is created before collection, not copied from reports.
# This resource accepts the narrow fixture schemas; no production full-scope claim.
class CollectorEvidence < Inspec.resource(1)
  name 'vps_collector_evidence'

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

  def parse_file(path)
    raise ArgumentError if File.size(path) > 1_048_576
    StrictObject.parse(File.read(path))
  end

  def consistent_run?
    contexts = %w[provider ipv4 ipv6].map { |n| parse_file("/fixture/#{n}.context.json") }
    run_ids = contexts.map { |c| c.fetch('run_id') }
    starts = contexts.map { |c| timestamp(c.fetch('started_at')) }
    run_ids.all? { |id| id.is_a?(String) && id.match?(/\A[a-zA-Z0-9-]{1,64}\z/) } && run_ids.uniq.size == 1 && starts.uniq.size == 1
  rescue StandardError
    false
  end

  def initialize(name)
    @name = name
  end

  def timestamp(value)
    raise ArgumentError unless value.is_a?(String) && value.match?(/\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\z/)
    date = Date.iso8601(value[0, 10])
    t = Time.iso8601(value)
    raise ArgumentError unless t.utc.to_date == date && t.strftime('%H:%M:%S') == value[11, 8]
    t
  end

  def read
    c = parse_file("/fixture/#{@name}.context.json")
    path = "/fixture/#{@name}.json"
    return [:missing, {}] unless File.file?(path)
    e = parse_file(path)
    return [:error, {}] unless e.is_a?(Hash) && e['schema_version'].is_a?(Integer) && e['schema_version'] == 1
    return [:error, {}] unless e['collector'] == c.fetch('collector') && %w[ok error missing_credentials env_unavailable].include?(e['status'])
    return [:error, {}] if e['status'] == 'error'
    return [:error, {}] unless e['run_id'].is_a?(String) && e['target_identity'].is_a?(Hash) && e['scope'].is_a?(Hash) && e['data'].is_a?(Hash)
    # Use the actual verifier clock, not an earlier fixture generation time.
    now = Time.now.utc
    start = timestamp(c.fetch('started_at'))
    collected = timestamp(e['collected_at'])
    ttl = e['ttl_seconds']
    maximum = c.fetch('max_ttl_seconds')
    return [:error, {}] unless ttl.is_a?(Integer) && ttl.positive? && maximum.is_a?(Integer) && maximum.between?(1, 300) && now >= start && collected <= now
    expected_identity = c.fetch('target_identity')
    identity = e['target_identity']
    return [:error, {}] unless identity.all? { |k, v| expected_identity.key?(k) && expected_identity[k].class == v.class && expected_identity[k] == v }
    scope = c.fetch('scope')
    observed = e['scope']
    return [:error, {}] unless observed.reject { |k, _| k == 'complete' } == scope && [true, false].include?(observed['complete'])
    data = e['data']
    if e['status'] == 'ok'
      return [:error, {}] unless valid_data?(data, scope)
    end
    return [:missing, {}] unless e['status'] == 'ok' && observed['complete'] && identity == expected_identity &&
      c.fetch('identity_binding_verified') == true && e['run_id'] == c.fetch('run_id') &&
      collected >= start && now - collected <= [ttl, maximum].min
    [:valid, data]
  rescue StandardError
    [:error, {}]
  end

  def valid_data?(data, scope)
    if @name == 'provider'
      return false unless data.keys.sort == %w[attachments guard_ingress_count]
      a = data['attachments']
      return false unless a.is_a?(Array) && a.all? { |v| v.is_a?(Hash) && v.keys.sort == %w[id status] && v['id'].is_a?(Integer) && v['id'].positive? && %w[applied pending].include?(v['status']) }
      return false unless a.map { |v| v['id'] }.uniq.size == a.size
      count = data['guard_ingress_count']
      a.any? { |v| v['id'] == scope['guard_id'] } ? count.is_a?(Integer) && count >= 0 : count.nil?
    else
      data.keys == ['ports'] && data['ports'].is_a?(Hash) &&
        data['ports'].all? { |p, s| scope.fetch('ports').map(&:to_s).include?(p) && %w[open closed filtered unfiltered open|filtered closed|filtered].include?(s) }
    end
  end
end
