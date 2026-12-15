# frozen_string_literal: true
require 'json'
require 'time'
require 'fileutils'
require 'net/http'
require_relative '../../../scripts/audit_run'
require_relative '../../../profiles/identity/libraries/identity_contract'

module IdentityCases
  module_function
  LAYERS = IdentityContract::LAYERS
  CASES = %w[matching other-ssh other-docker other-provider other-network missing stale wrong-run wrong-key invalid-descriptor mixed].freeze
  def read(dir, name)
    AuditStrictJSON.parse(File.read(File.join(dir, name)))
  end
  def write(dir, name, data)
    File.write(File.join(dir, name), JSON.generate(data))
  end
  def envelope(d, layer, facts, status = 'ok')
    { 'run_id' => d.fetch('run_id'), 'layer' => layer, 'collected_at' => Time.now.utc.iso8601(6), 'status' => status, 'facts' => facts }
  end
  def descriptor(dir, id, ip, fingerprint, server, run, start)
    d = { 'instance_id' => id, 'private_ipv4' => ip, 'fingerprint' => fingerprint, 'server_id' => Integer(server), 'run_id' => run,
      'started_at' => start, 'scope' => 'private-lab', 'ttl_seconds' => 300 }
    abort 'invalid fixture descriptor' unless IdentityContract.valid_descriptor?(d)
    write(dir, 'descriptor.json', d)
  end
  def observe(dir, layer, *args)
    d = read(dir, 'descriptor.json')
    policy = nil
    facts = case layer
            when 'ssh'
              # A successful strict-key SSH session returned this instance marker.
              { 'endpoint' => args.fetch(0), 'fingerprint' => args.fetch(1), 'instance_id' => args.fetch(2) }
            when 'docker'
              raw = AuditStrictJSON.parse(STDIN.read)
              abort 'unexpected Docker response' unless raw.is_a?(Array) && raw.size == 1 && raw[0].dig('State', 'Running') == true
              nets = raw[0].fetch('NetworkSettings').fetch('Networks')
              abort 'unexpected network scope' unless nets.keys == [args.fetch(0)]
              config = raw[0].fetch('HostConfig')
              bindings = config['PortBindings']
              abort 'invalid Docker binding facts' unless bindings.nil? || bindings.is_a?(Hash)
              abort 'invalid publish-all flag' unless [true, false].include?(config['PublishAllPorts'])
              policy = { 'no_published_ports' => (bindings.nil? || bindings.empty?) && config['PublishAllPorts'] == false }
              { 'instance_id' => raw[0].fetch('Id'), 'private_ipv4' => nets.values.first.fetch('IPAddress') }
            when 'provider'
              # A loopback HTTP simulator models an independent registry, not
              # a live Hetzner API, and returns only the requested mapping.
              port = Integer(args.fetch(0))
              uri = URI("http://127.0.0.1:#{port}/#{d.fetch('server_id')}.json")
              http = Net::HTTP.new(uri.host, uri.port, nil)
              http.open_timeout = http.read_timeout = 3
              response = http.get(uri.path)
              abort 'fixture registry unavailable' unless response.code == '200' && response.body.bytesize <= 65_536
              mapping = AuditStrictJSON.parse(response.body)
              abort 'invalid registry response' unless mapping.keys.sort == %w[guard_attached private_ipv4 server_id] && [true, false].include?(mapping['guard_attached'])
              policy = { 'guard_attached' => mapping.fetch('guard_attached') }
              mapping.slice('private_ipv4', 'server_id')
            when 'network'
              xml = File.read(args.fetch(0))
              abort 'unexpected scan' if xml.bytesize > 65_536 || xml.match?(/<!ENTITY/i) || xml.gsub(/<!DOCTYPE\s+nmaprun\s*>/, '').match?(/<!DOCTYPE/i)
              root = REXML::Document.new(xml).root
              abort 'invalid scan result' unless root.name == 'nmaprun' && root.elements['runstats/finished'].attributes['exit'] == 'success'
              hosts = root.get_elements('host')
              abort 'unexpected host count' unless hosts.size == 1 && hosts.first.elements['status'].attributes['state'] == 'up'
              addresses = hosts.first.get_elements('address').select { |a| a.attributes['addrtype'] == 'ipv4' }
              abort 'unexpected address count' unless addresses.size == 1
              scan = root.get_elements('scaninfo')
              abort 'invalid scan scope' unless scan.size == 1 && scan.first.attributes['type'] == 'connect' && scan.first.attributes['protocol'] == 'tcp' && scan.first.attributes['numservices'] == '2' && scan.first.attributes['services'] == '22,18081'
              ports = hosts.first.get_elements('ports/port')
              abort 'invalid explicit ports' unless ports.size == 2 && ports.all? { |p| p.attributes['protocol'] == 'tcp' } && ports.map { |p| p.attributes['portid'] }.sort == %w[18081 22]
              states = ports.to_h { |p| [p.attributes['portid'], p.elements['state'].attributes['state']] }
              abort 'expected real SSH listener' unless states['22'] == 'open'
              abort 'incomplete private scan' unless %w[open closed].include?(states['18081'])
              policy = { 'extra_port_closed' => states['18081'] == 'closed' }
              { 'private_ipv4' => addresses.first.attributes['addr'], 'vantage' => 'private-runner' }
            else abort 'unknown layer'
            end
    identity = envelope(d, layer, facts)
    write(dir, "#{layer}.json", identity)
    write(dir, "#{layer}.policy.json", { "identity" => identity, "data" => policy }) if policy
  end

  def generate(dir)
    CASES.each do |name|
      path = File.join(dir, name)
      FileUtils.mkdir_p(path)
      d = read(File.join(dir, 'a'), 'descriptor.json')
      write(path, 'descriptor.json', d)
      LAYERS.each do |layer|
        origin = name == "other-#{layer}" || (name == 'mixed' && layer == 'docker') ? 'b' : 'a'
        e = read(File.join(dir, origin), "#{layer}.json")
        case name
        when 'stale' then e['collected_at'] = (Time.now.utc - 3600).iso8601(6) if layer == 'network'
        when 'wrong-run' then e['run_id'] = 'previous-run' if layer == 'ssh'
        when 'wrong-key'
          if layer == 'ssh'
            # Actual failed strict host-key session recorded by harness.
            e = read(dir, 'wrong-key.json')
          end
        end
        next if name == 'missing' && layer == 'provider' || name == 'mixed' && layer == 'network'
        write(path, "#{layer}.json", e)
      end
      write(path, 'descriptor.json', d.merge('scope' => 'public')) if name == 'invalid-descriptor'
    end
  end

  def inventory
    profile = 'vps-target-identity'
    make = ->(id, label, role, deps) { { profile: profile, id: id, layer: 'identity', required: true, assertion_count: 1,
      assertion_labels: [[label]], gate: role, requires: deps.map { |dep| [profile, dep] } } }
    [make.call('target-descriptor-integrity', 'trusted target descriptor is valid for private laboratory scope', :integrity, [])] +
      LAYERS.flat_map do |layer|
        [make.call("#{layer}-identity-integrity", "#{layer} identity integrity has no contradiction", :integrity, ['target-descriptor-integrity']),
         make.call("#{layer}-identity-available", "#{layer} identity availability is independently bound to this run and target", :availability, ['target-descriptor-integrity', "#{layer}-identity-integrity"])]
      end
  end
  def verify(dir)
    CASES.each do |name|
      expected = inventory.to_h { |i| [i[:id], 'PASS'] }
      case name
      when /\Aother-(.+)\z/ then layer = Regexp.last_match(1); expected["#{layer}-identity-integrity"] = expected["#{layer}-identity-available"] = 'ERROR'
      when 'missing' then expected['provider-identity-available'] = 'MISSING_EVIDENCE'
      when 'stale' then expected['network-identity-available'] = 'MISSING_EVIDENCE'
      when 'wrong-run' then expected['ssh-identity-available'] = 'MISSING_EVIDENCE'
      when 'wrong-key' then expected['ssh-identity-integrity'] = expected['ssh-identity-available'] = 'ERROR'
      when 'invalid-descriptor' then expected.transform_values! { 'ERROR' }
      when 'mixed'
        expected['docker-identity-integrity'] = expected['docker-identity-available'] = 'ERROR'
        expected['network-identity-available'] = 'MISSING_EVIDENCE'
      end
      native = Integer(File.read(File.join(dir, "#{name}.exit")))
      report = AuditStrictJSON.parse(File.read(File.join(dir, "#{name}.json")))
      findings = AuditSummary.normalize(report: report, expected: inventory, native_exit: native, as_of: Date.today)
      summary = AuditSummary.aggregate(findings, scope: 'same-target-private-lab')
      actual = findings.to_h { |i| [i[:id], i[:status]] }
      code = expected.value?('ERROR') ? 1 : expected.value?('MISSING_EVIDENCE') ? 3 : 0
      raise "#{name}: expected #{expected}, actual #{actual}" unless actual == expected && findings.size == expected.size && summary[:exit_code] == code
      summary[:full_compliance] = false
      write(dir, "#{name}.summary.json", summary)
      puts "PASS #{name}: canonical exit #{code}"
    end
  end
end
require 'rexml/document' if ARGV.first == 'observe'
if $PROGRAM_NAME == __FILE__
  mode, dir, *args = ARGV
  abort 'unknown operation' unless %w[descriptor observe generate verify].include?(mode)
  IdentityCases.public_send(mode, dir, *args)
end
