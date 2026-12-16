# frozen_string_literal: true

require 'digest'
require 'json'
require 'securerandom'
require_relative 'production_config'
require_relative 'strict_json'

# Local admission contract for a challenge observed over the pinned Cinc SSH
# transport. Not an attestation by the remote host or a cloud identity proof.
module ProductionHostBinding
  module_function
  HEX = /\A[0-9a-f]{64}\z/
  RUN_ID = /\A[0-9a-f]{24}\z/
  CONTROL = 'production-ssh-run-binding'
  PROFILE = 'vps-host'
  MAX_BYTES = 16 * 1024 * 1024

  def descriptor(config:, target_id:, run_id:)
    target = config.fetch('targets').fetch(target_id)
    ssh = target.fetch('ssh')
    ProductionConfig.require_valid(ProductionConfig.matches(target_id, ProductionConfig::ID) && RUN_ID.match?(run_id))
    host = ssh.fetch('host')
    port = ssh.fetch('port')
    user = ssh.fetch('user')
    pin = ssh.fetch('host_key_fingerprint')
    ProductionConfig.require_valid(ProductionConfig.port(port) && ProductionConfig.matches(user, ProductionConfig::USER) && user != 'root' && ProductionConfig.matches(pin, ProductionConfig::FINGERPRINT))
    ProductionConfig.ip(host) unless ProductionConfig.matches(host, ProductionConfig::HOST) && !host.match?(/\A[0-9.]+\z/)
    # Copy every string to avoid mutable aliases to the caller's inventory.
    fields = { 'run_id' => run_id, 'target_id' => target_id, 'host' => host,
               'port' => port, 'user' => user, 'fingerprint' => pin,
               'nonce' => SecureRandom.hex(32) }.transform_values { |v| v.is_a?(String) ? v.dup.freeze : v }
    fields.merge('challenge' => challenge(fields).freeze).freeze
  end

  def challenge(fields)
    Digest::SHA256.hexdigest(JSON.generate(%w[run_id target_id host port user fingerprint nonce].map { |key| fields.fetch(key) }))
  end

  def spec(descriptor)
    value = descriptor.fetch('challenge')
    raise ArgumentError unless HEX.match?(value) && value == challenge(descriptor)
    { profile: PROFILE, id: CONTROL, layer: 'identity', required: true,
      assertion_count: 1, gate: :integrity, assertion_labels: [["SSH run binding observed #{value}"]] }
  end

  # Called with the actual bounded native report after the trusted executor
  # confirms the process exit and container cleanup. No receipt is accepted
  # from the remote target. The run nonce alone is not authentication.
  def receipt(descriptor:, report:, execution:)
    expected = spec(descriptor)
    return nil unless execution.is_a?(Hash) && execution[:state] == 'exited' && execution[:cleanup_confirmed] == true && [0, 100, 101].include?(execution[:native_exit])
    return nil unless report.is_a?(String) && report.bytesize.between?(1, MAX_BYTES)
    parsed = AuditStrictJSON.parse(report)
    profiles = parsed.fetch('profiles')
    return nil unless profiles.is_a?(Array) && profiles.size == 1 && profiles.first.fetch('name') == PROFILE
    controls = profiles.first.fetch('controls')
    return nil unless controls.is_a?(Array)
    matches = controls.select { |control| control.fetch('id') == CONTROL }
    return nil unless matches.size == 1 && [nil, {}].include?(matches.first['waiver_data'])
    results = matches.first.fetch('results')
    return nil unless results.is_a?(Array) && results.size == 1
    result = results.first
    return nil unless result.fetch('status') == 'passed' && result.fetch('code_desc') == expected[:assertion_labels].first.first && !result['exception'] && !result['backtrace']
    { 'run_id' => descriptor.fetch('run_id'), 'target_id' => descriptor.fetch('target_id'),
      'challenge' => descriptor.fetch('challenge'), 'report_sha256' => Digest::SHA256.hexdigest(report),
      'native_exit' => execution.fetch(:native_exit), 'binding' => 'pinned-ssh-run-challenge' }
  rescue StandardError
    nil
  end
end
