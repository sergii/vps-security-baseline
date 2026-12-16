# frozen_string_literal: true
require 'ipaddr'
require 'json'

# All commands are fixed or composed from validated context tokens.
# Do not expose command stdout, stderr or arbitrary configuration in reports.
class HostObservations < Inspec.resource(1)
  name 'vps_host_observations'

  def initialize(contexts, observation_mode = 'fixture')
    raise ArgumentError, 'invalid observation mode' unless %w[fixture production].include?(observation_mode)
    @contexts = contexts
    @observation_mode = observation_mode
  end

  def run_binding(challenge)
    return false unless @observation_mode == 'production' && challenge.is_a?(String) && challenge.match?(/\A[0-9a-f]{64}\z/)
    # Only fixed lowercase hexadecimal input reaches the remote shell.
    result = inspec.command("/usr/bin/printf '%s' '#{challenge}'")
    result.exit_status == 0 && result.stdout == challenge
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
  def firewall
    command = @observation_mode == 'production' ? '/usr/bin/sudo -n /usr/sbin/nft -j list ruleset' : '/usr/bin/sudo -n /usr/local/sbin/lab-read firewall'
    r = inspec.command(command)
    return nil unless r.exit_status == 0
    entries = JSON.parse(r.stdout).fetch('nftables')
    return nil unless entries.is_a?(Array)
    chains = entries.filter_map { |e| e['chain'] if e.is_a?(Hash) }.select { |c| c['hook'] == 'input' }
    return nil unless chains.all? { |c| %w[accept drop].include?(c['policy']) && %w[inet ip ip6].include?(c['family']) }
    # This control covers base-chain default policy only, not rule reachability.
    { ipv4: chains.any? { |c| %w[inet ip].include?(c['family']) && c['policy'] == 'drop' },
      ipv6: chains.any? { |c| %w[inet ip6].include?(c['family']) && c['policy'] == 'drop' } }
  rescue JSON::ParserError, KeyError, TypeError, NoMethodError
    nil
  end

  def service_bindings(service)
    return nil unless %w[postgres redis].include?(service)
    command = if @observation_mode == 'production'
                case service
                when 'postgres'
                  "/usr/bin/sudo -n -u postgres /usr/bin/psql -X -w -At -h /var/run/postgresql -p 5432 -d postgres -c 'SHOW listen_addresses'"
                when 'redis'
                  '/usr/bin/redis-cli -h 127.0.0.1 -p 6379 --raw CONFIG GET bind'
                end
              else
                "/usr/bin/sudo -n /usr/local/sbin/lab-read #{service}"
              end
    r = inspec.command(command)
    return nil unless r.exit_status == 0
    lines = r.stdout.lines.map(&:strip)
    if service == 'redis'
      return nil unless lines.size == 2 && lines.first == 'bind'
      addresses = lines.last.split
    else
      return nil unless lines.size == 1
      addresses = lines.first.split(',').map(&:strip)
    end
    return nil if addresses.empty?
    addresses.map do |a|
      next false if %w[* 0.0.0.0 ::].include?(a)
      next true if a == 'localhost'
      IPAddr.new(a.delete_prefix('-')).loopback?
    end
  rescue ArgumentError, IPAddr::InvalidAddressError
    nil
  end
end
