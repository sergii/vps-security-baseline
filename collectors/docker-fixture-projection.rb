# frozen_string_literal: true
require 'json'

# Trusted fixture-side Engine API projection. This is not a general remote
# Docker collector. It never forwards raw inspect records or environment data.
module DockerFixtureProjection
  module_function
  def project(records, expected)
    return nil unless records.is_a?(Array) && records.length == 2
    by_id = records.to_h { |r| [r.fetch('Id'), r] }
    return nil unless by_id.keys.sort == expected.values.sort
    running = by_id.fetch(expected.fetch('running'))
    planned = by_id.fetch(expected.fetch('planned'))
    return nil unless running.dig('State', 'Running') == true && planned.dig('State', 'Status') == 'created'
    live = running.fetch('HostConfig')
    config = planned.fetch('HostConfig')
    return nil unless (live['PortBindings'].nil? || live['PortBindings'] == {}) && live['PublishAllPorts'] == false
    return nil unless [true, false].include?(live['Privileged'])
    return nil unless config['PublishAllPorts'] == false
    caps = %w[CapAdd CapDrop].to_h do |key|
      value = live[key]
      return nil unless value.nil? || (value.is_a?(Array) && value.all? { |c| c.is_a?(String) && c.match?(/\A[A-Z_]+\z/) })
      [key, Array(value)]
    end
    options = Array(live['SecurityOpt'])
    bindings = config.fetch('PortBindings')
    return nil unless bindings.is_a?(Hash) && bindings.keys == ['8080/tcp']
    ips = bindings.values.flatten.map do |b|
      ip = b.fetch('HostIp')
      return nil unless %w[127.0.0.1 ::1 0.0.0.0 ::].include?(ip) || ip == ''
      ip
    end
    return nil unless ips.length == 1
    { 'privileged' => live['Privileged'], 'no_new_privileges' => options.any? { |o| %w[no-new-privileges no-new-privileges:true no-new-privileges=true].include?(o) },
      'cap_add' => caps.fetch('CapAdd'), 'cap_drop' => caps.fetch('CapDrop'), 'bindings' => ips }
  rescue KeyError, TypeError, NoMethodError
    nil
  end
end

if $PROGRAM_NAME == __FILE__
  output, running, planned = ARGV
  projected = DockerFixtureProjection.project(JSON.parse(STDIN.read), { 'running' => running, 'planned' => planned })
  File.write(output, JSON.generate(projected))
end
