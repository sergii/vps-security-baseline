# frozen_string_literal: true
require 'ipaddr'

# All commands are fixed or composed from validated context tokens.
# Do not expose command stdout, stderr or arbitrary configuration in reports.
class HostObservations < Inspec.resource(1)
  name 'vps_host_observations'

  def initialize(contexts)
    @contexts = contexts
  end

  def ssh
    return nil unless @contexts.is_a?(Array) && @contexts.size.between?(1, 16)
    return nil unless @contexts.uniq == @contexts
    args = @contexts.map do |c|
      return nil unless c.is_a?(Hash) && c.keys.sort == %w[addr host laddr lport user]
      return nil unless c['user'].is_a?(String) && c['user'].match?(/\A[a-z_][a-z0-9_-]{0,31}\z/)
      return nil unless c['host'].is_a?(String) && c['host'].match?(/\A[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}\z/)
      return nil unless %w[addr laddr].all? { |k| c[k].is_a?(String) && c[k].match?(/\A[0-9a-fA-F:.]+\z/) && IPAddr.new(c[k]) }
      return nil unless c['lport'].is_a?(Integer) && c['lport'].between?(1, 65535)
      "user=#{c['user']},host=#{c['host']},addr=#{c['addr']},laddr=#{c['laddr']},lport=#{c['lport']}"
    end
    outputs = ['/usr/bin/sudo -n /usr/sbin/sshd -T'] + args.map { |a| "/usr/bin/sudo -n /usr/sbin/sshd -T -C #{a}" }
    results = outputs.map { |cmd| inspec.command(cmd) }
    return nil unless results.all? { |r| r.exit_status == 0 }
    results.map do |r|
      pairs = r.stdout.lines.filter_map do |line|
        key, value = line.strip.split(/\s+/, 2)
        [key, value] if %w[passwordauthentication kbdinteractiveauthentication permitrootlogin].include?(key)
      end
      return nil unless pairs.map(&:first).sort == %w[kbdinteractiveauthentication passwordauthentication permitrootlogin]
      pairs.to_h
    end
  rescue ArgumentError, IPAddr::InvalidAddressError
    nil
  end

  def ssh_mode
    r = inspec.command('/usr/bin/stat -c %a /etc/ssh/sshd_config')
    return nil unless r.exit_status == 0 && r.stdout.strip.match?(/\A[0-7]{3,4}\z/)
    r.stdout.strip.to_i(8)
  end

  def apt
    r = inspec.command('/usr/bin/apt-config dump')
    return nil unless r.exit_status == 0
    keys = %w[APT::Periodic::Update-Package-Lists APT::Periodic::Unattended-Upgrade]
    values = {}
    r.stdout.lines.each do |line|
      m = /\A(\S+) "([^"]*)";\s*\z/.match(line)
      next unless m && keys.include?(m[1])
      return nil if values.key?(m[1]) || !m[2].match?(/\A\d+\z/)
      values[m[1]] = m[2].to_i
    end
    # Absent configuration is not treated as evidence of enabled updates.
    keys.to_h { |k| [k, values.fetch(k, 0)] }
  end

  def listeners
    r = inspec.command('/usr/bin/ss -H -ltn')
    return nil unless r.exit_status == 0
    r.stdout.lines.reject { |l| l.strip.empty? }.map do |line|
      columns = line.split
      return nil unless columns.length >= 5 && columns[0] == 'LISTEN'
      host, port = columns[3].split(/:(?=[^:]*\z)/, 2)
      return nil unless host && port && port.match?(/\A\d+\z/) && port.to_i.between?(1, 65535)
      host = host.delete_prefix('[').delete_suffix(']')
      loopback = host == '*' ? false : IPAddr.new(host.split('%', 2).first).loopback?
      { port: port.to_i, loopback: loopback }
    end
  rescue ArgumentError, IPAddr::InvalidAddressError
    nil
  end
end
