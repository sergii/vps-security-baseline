# frozen_string_literal: true
require 'fileutils'
require 'json'
require 'time'
require_relative '../../../scripts/summarize'
require 'securerandom'

module CollectorCases
  module_function
  NAMES = %w[provider ipv4 ipv6].freeze
  CASES = %w[healthy exposed filtered mixed stale wrong-target wrong-run missing-token denied missing-file unavailable malformed unbound omitted detached pending wrong-provider bad-time wrong-context-run duplicate-field duplicate-nested duplicate-provider wrong-scan-scope scan-error].freeze

  def context(name, variant, run_id, started_at)
    server_id = { 'exposed' => 124, 'detached' => 125, 'pending' => 126, 'wrong-provider' => 127, 'duplicate-provider' => 128 }.fetch(variant, 123)
    scope = name == 'provider' ? { 'guard_id' => server_id + 100, 'kind' => 'provider-guard' } :
      { 'family' => name, 'target' => name == 'ipv4' ? '127.0.0.1' : '::1', 'protocol' => 'tcp', 'ports' => [18080, 18081], 'vantage' => 'runner-loopback-fixture' }
    identity = name == 'provider' ? { 'provider_server_id' => server_id,
      'public_ipv4' => '203.0.113.5', 'public_ipv6_prefix' => '2001:db8::/64' } : { 'scan_address' => scope['target'] }
    { 'collector' => { 'name' => name, 'version' => '1' }, 'run_id' => run_id,
      'started_at' => started_at, 'max_ttl_seconds' => 300,
      'target_identity' => identity, 'scope' => scope, 'identity_binding_verified' => true }
  end

  def contexts_for(variant)
    run_id = SecureRandom.hex(12)
    started_at = Time.now.utc.iso8601(6)
    NAMES.to_h { |name| [name, context(name, variant, run_id, started_at)] }
  end

  def prepare(dir)
    File.write(File.join(dir, 'live-contexts.json'), JSON.generate(contexts_for('healthy')))
  end

  def generate(dir, port)
    require_relative '../../../collectors/cloud-network'
    contexts = JSON.parse(File.read(File.join(dir, 'live-contexts.json')))
    observed = {}
    NAMES.each do |name|
      c = contexts[name]
      observed[name] = if name == 'provider'
        CloudNetwork.provider(c, port, ENV.fetch('C3_CANARY'))
      else
        CloudNetwork.nmap(c, File.read(File.join(dir, "#{name}.xml")), 0, collected_at: File.read(File.join(dir, "#{name}.time")).strip)
      end
      raise "collector failed: #{name}" unless observed[name]['status'] == 'ok'
      if name != 'provider'
        raise "unexpected live port observations: #{name}" unless observed[name]['data']['ports']['18080'] == 'open'
        # A single aggregated closed port may be omitted by Nmap; don't infer it.
      end
    end
    # Deterministic synthetic XML covers closed, filtered and omitted results.
    # The live case retains the separately captured native loopback observation.
    CASES.each do |variant|
      path = File.join(dir, variant)
      FileUtils.mkdir_p(path, mode: 0o700)
      scenario_contexts = contexts_for(variant)
      NAMES.each do |name|
        c = scenario_contexts.fetch(name)
        if name == 'provider'
          token = case variant
                  when 'missing-token' then nil
                  when 'denied' then 'invalid-fixture-token'
                  else ENV.fetch('C3_CANARY')
                  end
          e = CloudNetwork.provider(c, port, token)
        else
          # Deterministic native XML inputs supplement the real loopback scan.
          states = case variant
                   when 'exposed', 'wrong-context-run' then %w[open closed]
                   when 'filtered' then %w[filtered closed]
                   when 'mixed' then %w[open filtered]
                   when 'omitted' then ['closed']
                   else %w[closed closed]
                   end
          family = c['scope']['family']
          addr = c['scope']['target']
          ports = states.each_with_index.map { |s, i| "<port protocol='tcp' portid='#{18080+i}'><state state='#{s}'/></port>" }.join
          services = variant == 'wrong-scan-scope' && name == 'ipv6' ? '18080,18082' : '18080-18081'
          xml = "<nmaprun scanner='nmap'><scaninfo type='connect' protocol='tcp' numservices='2' services='#{services}'/><host><status state='up'/><address addr='#{addr}' addrtype='#{family}'/><ports>#{ports}</ports></host><runstats><finished exit='success'/></runstats></nmaprun>"
          e = CloudNetwork.nmap(c, xml, 0)
        end
        if name == 'ipv6'
          case variant
          when 'stale' then e['collected_at'] = (Time.now.utc - 3600).iso8601(6)
          when 'wrong-target' then e['target_identity']['scan_address'] = '2001:db8::9'
          when 'wrong-run' then e['run_id'] = 'previous-run'
          when 'unavailable' then e = CloudNetwork.nmap(c, '', 1, unavailable: true)
          when 'scan-error' then e = CloudNetwork.nmap(c, '', 1)
          when 'bad-time' then e['collected_at'] = '2026-02-30T00:00:00Z'
          when 'wrong-context-run' then c['run_id'] = e['run_id'] = 'different-run'
          when 'malformed' then e = CloudNetwork.nmap(c, '<broken', 0)
          when 'unbound' then c['identity_binding_verified'] = false
          end
        end
        c['evaluated_at'] = Time.now.utc.iso8601(6)
        File.write(File.join(path, "#{name}.context.json"), JSON.generate(c))
        next if variant == 'missing-file' && name == 'ipv6'
        encoded = JSON.generate(e)
        encoded = encoded.sub(/\A\{/, '{"schema_version":1,') if variant == 'duplicate-field' && name == 'ipv6'
        encoded = encoded.sub('"ports":{', '"ports":{"18080":"open",') if variant == 'duplicate-nested' && name == 'ipv6'
        File.write(File.join(path, "#{name}.json"), encoded)
      end
    end
    # Evaluate the actual open-port observations separately, including any
    # omitted aggregated ports, without substituting synthetic states.
    path = File.join(dir, 'live')
    FileUtils.mkdir_p(path)
    NAMES.each do |name|
      c = contexts[name]
      c['evaluated_at'] = Time.now.utc.iso8601(6)
      File.write(File.join(path, "#{name}.context.json"), JSON.generate(c))
      File.write(File.join(path, "#{name}.json"), JSON.generate(observed[name]))
    end
  end

  def inventory
    cross_layer = { profile: 'vps-cloud-network', id: 'run-context-integrity', layer: 'execution', required: true, assertion_count: 1, assertion_labels: [['cross-layer run context has one independently prepared run identity and start time']], gate: :integrity }
    [cross_layer] + NAMES.flat_map do |name|
      specs = [
        ["#{name}-integrity", "#{name} evidence integrity is valid", :integrity, []],
        ["#{name}-available", "#{name} evidence availability is complete", :availability, ["#{name}-integrity"]]
      ]
      if name == 'provider'
        specs << ['provider-guard-policy', 'provider guard policy has only the required applied guard with no ingress rules', nil, %w[provider-integrity provider-available]]
      else
        [18080, 18081].each do |p|
          specs << ["#{name}-#{p}-observed", "#{name} port #{p} observation is definitive", :availability, ["#{name}-integrity", "#{name}-available"]]
          specs << ["#{name}-#{p}-policy", "#{name} port #{p} policy is closed", nil, ["#{name}-integrity", "#{name}-available", "#{name}-#{p}-observed"]]
        end
      end
      specs.map do |id, label, gate, deps|
        spec = { profile: 'vps-cloud-network', id: id, layer: name == 'provider' ? 'provider' : 'network', required: true, assertion_count: 1, assertion_labels: [[label]] }
        spec[:gate] = gate if gate
        spec[:requires] = (['run-context-integrity'] + deps).map { |d| ['vps-cloud-network', d] }
        spec
      end
    end
  end

  def verify(dir)
    (CASES + ['live']).each do |name|
      expected = inventory.to_h { |i| [i[:id], 'PASS'] }
      case name
      when 'exposed'
        expected['provider-guard-policy'] = 'FAIL'
        %w[ipv4 ipv6].each { |n| expected["#{n}-18080-policy"] = 'FAIL' }
      when 'filtered', 'mixed', 'omitted'
        %w[ipv4 ipv6].each do |n|
          p = name == 'filtered' ? 18080 : 18081
          expected["#{n}-#{p}-observed"] = expected["#{n}-#{p}-policy"] = 'MISSING_EVIDENCE'
          expected["#{n}-18080-policy"] = 'FAIL' if name == 'mixed'
        end
      when 'stale', 'missing-file', 'unavailable', 'unbound', 'wrong-target', 'wrong-run', 'malformed', 'bad-time', 'duplicate-field', 'duplicate-nested', 'wrong-scan-scope', 'scan-error'
        status = %w[wrong-target malformed bad-time duplicate-field duplicate-nested wrong-scan-scope scan-error].include?(name) ? 'ERROR' : 'MISSING_EVIDENCE'
        expected.keys.grep(/\Aipv6-/).each { |k| expected[k] = status unless k == 'ipv6-integrity' && status != 'ERROR' }
      when 'missing-token', 'denied', 'pending'
        expected['provider-available'] = expected['provider-guard-policy'] = 'MISSING_EVIDENCE'
      when 'detached'
        expected['provider-guard-policy'] = 'FAIL'
      when 'wrong-provider', 'duplicate-provider'
        %w[provider-integrity provider-available provider-guard-policy].each { |k| expected[k] = 'ERROR' }
      when 'wrong-context-run'
        expected.transform_values! { 'ERROR' }
      when 'live'
        %w[ipv4 ipv6].each do |n|
          expected["#{n}-18080-policy"] = 'FAIL'
          # Only the second port can be aggregated in this two-port scan.
          facts = JSON.parse(File.read(File.join(dir, "#{name}.#{n}.facts.json")))
          state = facts.fetch('data').fetch('ports')['18081']
          raise 'unexpected live second port' unless state.nil? || state == 'closed'
          if state.nil?
            expected["#{n}-18081-observed"] = expected["#{n}-18081-policy"] = 'MISSING_EVIDENCE'
          end
        end
      end
      code = expected.value?('ERROR') ? 1 : expected.value?('FAIL') ? 2 : expected.value?('MISSING_EVIDENCE') ? 3 : 0
      report = JSON.parse(File.read(File.join(dir, "#{name}.json")))
      native = Integer(File.read(File.join(dir, "#{name}.exit")))
      findings = AuditSummary.normalize(report: report, expected: inventory, native_exit: native, as_of: Date.today)
      summary = AuditSummary.aggregate(findings, scope: 'collector-loopback-fixture')
      actual = findings.to_h { |i| [i[:id], i[:status]] }
      raise "#{name}: expected #{expected}, got #{actual}" unless actual == expected && summary[:exit_code] == code && findings.size == expected.size
      File.write(File.join(dir, "#{name}.summary.json"), JSON.pretty_generate(summary))
      puts "PASS #{name}: exact outcomes, canonical exit #{code}"
    end
  end
end

if $PROGRAM_NAME == __FILE__
  mode, dir, port = ARGV
  case mode
  when 'prepare' then CollectorCases.prepare(dir)
  when 'generate' then CollectorCases.generate(dir, Integer(port))
  when 'verify' then CollectorCases.verify(dir)
  else abort 'unknown collector test operation'
  end
end
