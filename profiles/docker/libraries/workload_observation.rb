# frozen_string_literal: true
require 'json'

class WorkloadObservation < Inspec.resource(1)
  name 'vps_workload_observation'

  def facts
    data = JSON.parse(File.read('/fixture/workloads.json'))
    return nil unless data.is_a?(Hash) && data.keys.sort == %w[bindings cap_add cap_drop no_new_privileges privileged]
    return nil unless %w[privileged no_new_privileges].all? { |k| [true, false].include?(data[k]) }
    return nil unless %w[cap_add cap_drop bindings].all? { |k| data[k].is_a?(Array) && data[k].all? { |v| v.is_a?(String) } }
    data
  rescue JSON::ParserError, SystemCallError
    nil
  end
end
