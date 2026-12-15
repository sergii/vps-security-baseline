# frozen_string_literal: true
require 'json'
# InSpec loads the profile's library files in its embedded runtime.
class TargetBinding < Inspec.resource(1)
  name 'vps_target_binding'

  def read(path)
    stat = File.lstat(path)
    raise ArgumentError unless stat.file? && stat.size <= 65_536
    raw = File.read(path, 65_537)
    raise ArgumentError if raw.bytesize > 65_536
    # The fixture serialization is trusted; still reject ambiguous JSON.
    AuditStrictJSON.parse(raw)
  end

  def descriptor_valid
    IdentityContract.valid_descriptor?(read('/fixture/descriptor.json'))
  rescue StandardError
    false
  end

  def state(layer)
    d = read('/fixture/descriptor.json')
    path = "/fixture/#{layer}.json"
    e = File.exist?(path) || File.symlink?(path) ? read(path) : nil
    IdentityContract.classify(d, layer, e)
  rescue StandardError
    :error
  end
end
