# frozen_string_literal: true
require 'digest'
require_relative '../profiles/identity/libraries/identity_contract'

# The trusted local runner owns both the descriptor and provenance receipt.
# A digest detects mix-ups and tampering with reports, not a malicious runner
# able to rewrite the receipt. No signature or remote attestation is claimed.
module ReportBinding
  module_function
  STAGE_LAYERS = { 'host' => 'ssh', 'docker' => 'docker', 'provider' => 'provider', 'network' => 'network' }.freeze

  def receipt(descriptor:, stage:, evidence:, report_sha256:, native_exit:)
    raise ArgumentError unless IdentityContract.classify(descriptor, STAGE_LAYERS.fetch(stage), evidence) == :valid
    raise ArgumentError unless report_sha256.match?(/\A[0-9a-f]{64}\z/) && [0, 100, 101].include?(native_exit)
    { 'stage' => stage, 'identity' => evidence, 'report_sha256' => report_sha256, 'native_exit' => native_exit }
  end

  def classify(descriptor:, stage:, receipt:, report_sha256:, native_exit:, now: Time.now.utc)
    return :error unless IdentityContract.valid_descriptor?(descriptor) && STAGE_LAYERS.key?(stage)
    return :missing if receipt.nil?
    return :error unless receipt.is_a?(Hash) && receipt.keys.sort == %w[identity native_exit report_sha256 stage] &&
      receipt['stage'] == stage && receipt['report_sha256'].is_a?(String) &&
      receipt['report_sha256'].match?(/\A[0-9a-f]{64}\z/) && receipt['native_exit'].is_a?(Integer) &&
      [0, 100, 101].include?(receipt['native_exit'])
    return :error if report_sha256 && receipt['report_sha256'] != report_sha256
    return :error if native_exit && receipt['native_exit'] != native_exit
    state = IdentityContract.classify(descriptor, STAGE_LAYERS.fetch(stage), receipt['identity'], now: now)
    return state unless state == :valid
    report_sha256 ? :valid : :missing
  rescue ArgumentError, TypeError, KeyError
    :error
  end
end
