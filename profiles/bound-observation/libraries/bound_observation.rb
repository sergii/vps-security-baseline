# frozen_string_literal: true
class BoundObservation < Inspec.resource(1)
  name 'vps_bound_observation'

  def read(layer)
    key = { 'docker' => 'no_published_ports', 'provider' => 'guard_attached', 'network' => 'extra_port_closed' }.fetch(layer)
    descriptor = parse('/fixture/descriptor.json')
    observation = parse("/fixture/#{layer}.policy.json")
    return [:error, false] unless observation.is_a?(Hash) && observation.keys.sort == %w[data identity]
    state = IdentityContract.classify(descriptor, layer, observation['identity'])
    data = observation['data']
    return [:error, false] unless data.is_a?(Hash) && data.keys == [key] && [true, false].include?(data[key])
    [state, data[key]]
  rescue StandardError
    [:error, false]
  end

  def parse(path)
    stat = File.lstat(path)
    raise ArgumentError unless stat.file? && stat.size <= 65_536
    raw = File.read(path, 65_537)
    raise ArgumentError if raw.bytesize > 65_536
    AuditStrictJSON.parse(raw)
  end
end
