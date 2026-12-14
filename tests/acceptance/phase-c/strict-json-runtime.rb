# frozen_string_literal: true
require 'json'

# Load both exact implementations in the actual runtime, without invoking
# the network collector or Cinc DSL. The native profile also exercises it.
module Inspec
  def self.resource(_version)
    Class.new do
      def self.name(_value); end
    end
  end
end

require_relative '../../../collectors/cloud-network'
require_relative '../../../profiles/cloud-network/libraries/collector_evidence'
puts "Ruby #{RUBY_VERSION}; JSON #{JSON::VERSION}"
[CloudNetwork::StrictObject, CollectorEvidence::StrictObject].each do |parser|
  valid = '{"x":1,"nested":{"x":2},"array":[{"x":3},{"x":4}]}'
  abort 'valid JSON rejected' unless parser.parse(valid) == JSON.parse(valid)
  ['{"x":1,"x":1}', '{"x":1,"x":2}', '{"a":[{"x":1,"\\u0078":2}]}', '{"a":{"x":1,"x":2}}'].each do |duplicate|
    begin
      parser.parse(duplicate)
      abort 'duplicate accepted by strict JSON parser'
    rescue JSON::ParserError
      next
    end
  end
end
puts 'PASS strict JSON parser runtime capability and duplicate regressions'
