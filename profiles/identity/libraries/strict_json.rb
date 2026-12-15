# frozen_string_literal: true
require 'json'

# The same runtime-probed strict parser contract as C3.
module AuditStrictJSON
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

  def self.parse(text)
    StrictObject.parse(text)
  end
end
