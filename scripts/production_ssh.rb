# frozen_string_literal: true
require 'base64'
require 'digest'
require_relative 'production_config'

# Prepare a single operator-pinned known_hosts entry. This is not a successful
# SSH connection; the Cinc transport must independently enforce the pin.
module ProductionSSH
  module_function
  KEY_TYPES = %w[ssh-ed25519 ssh-rsa ecdsa-sha2-nistp256 ecdsa-sha2-nistp384 ecdsa-sha2-nistp521].freeze

  def prepare(ssh:, known_hosts_path:)
    host = ssh.fetch('host')
    port = ssh.fetch('port')
    user = ssh.fetch('user')
    fingerprint = ssh.fetch('host_key_fingerprint')
    ProductionConfig.require_valid(ProductionConfig.port(port) && ProductionConfig.matches(user, ProductionConfig::USER) && user != 'root' && ProductionConfig.matches(fingerprint, ProductionConfig::FINGERPRINT))
    ProductionConfig.ip(host) unless ProductionConfig.matches(host, ProductionConfig::HOST) && !host.match?(/\A[0-9.]+\z/)
    endpoint = port == 22 ? host : "[#{host}]:#{port}"
    raw = File.open(known_hosts_path, File::RDONLY | File::NOFOLLOW | File::NONBLOCK) do |f|
      ProductionConfig.require_valid(f.stat.file? && f.stat.size <= 16_384)
      f.read(16_385)
    end
    ProductionConfig.require_valid(raw.bytesize <= 16_384 && raw.ascii_only?)
    lines = raw.lines.reject { |line| line.strip.empty? || line.start_with?('#') }
    ProductionConfig.require_valid(lines.size == 1)
    fields = lines.first.strip.split(/\s+/)
    name, type, encoded = fields
    ProductionConfig.require_valid(fields.size == 3 && name == endpoint && KEY_TYPES.include?(type))
    blob = Base64.strict_decode64(encoded)
    ProductionConfig.require_valid(blob.bytesize.between?(16, 8192) && blob.bytesize >= 4 + type.bytesize && blob.unpack1('N') == type.bytesize && blob.byteslice(4, type.bytesize) == type)
    observed = 'SHA256:' + Base64.strict_encode64(Digest::SHA256.digest(blob)).delete_suffix('=')
    ProductionConfig.require_valid(observed == fingerprint)
    {
      known_hosts: "#{endpoint} #{type} #{encoded}\n",
      config: {'version'=>'1.2', 'credentials'=>{'ssh'=>{'production'=>{
        'host'=>host, 'port'=>port, 'user'=>user, 'key_files'=>['/keys/client'],
        'verify_host_key'=>true, 'non_interactive'=>true, 'ssh_config_file'=>['/keys/ssh_config']}}}},
      ssh_config: "Host *\n  StrictHostKeyChecking yes\n  GlobalKnownHostsFile /etc/ssh/ssh_known_hosts\n  UserKnownHostsFile /dev/null\n  IdentitiesOnly yes\n",
      authenticated: false
    }
  rescue KeyError, ArgumentError, TypeError, SystemCallError, IOError
    raise ProductionConfig::Invalid, 'invalid SSH trust configuration', cause: nil
  end
end
