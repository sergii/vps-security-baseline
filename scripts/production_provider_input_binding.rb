# frozen_string_literal: true
require 'digest'
require 'json'

# Hash the exact bytes read by the offline verifier. A nonce from the trusted
# SSH descriptor distinguishes even repeated run IDs. This is not a signature.
module ProductionProviderInputBinding
  module_function
  HEX = /\A[0-9a-f]{64}\z/
  MAX_BYTES = { 'context' => 16_384, 'policy' => 524_288, 'provider' => 16 * 1024 * 1024 }.freeze

  def challenge(nonce:, inputs:)
    raise ArgumentError unless nonce.is_a?(String) && HEX.match?(nonce)
    raise ArgumentError unless inputs.is_a?(Hash) && inputs.keys.sort == MAX_BYTES.keys.sort
    hashes = MAX_BYTES.map do |name, limit|
      raw = inputs.fetch(name)
      raise ArgumentError unless raw.is_a?(String) && raw.bytesize.between?(1, limit)
      Digest::SHA256.hexdigest(raw)
    end
    Digest::SHA256.hexdigest(JSON.generate(['provider-input-v1', nonce, *hashes]))
  end

  def read_raw(path, limit)
    raw = File.open(path, File::RDONLY | File::NOFOLLOW | File::NONBLOCK) do |file|
      raise ArgumentError unless file.stat.file? && file.stat.uid == Process.uid && (file.stat.mode & 0o077).zero? && file.stat.size.between?(1, limit)
      file.read(limit + 1)
    end
    raise ArgumentError unless raw && raw.bytesize.between?(1, limit)
    raw
  end
end
