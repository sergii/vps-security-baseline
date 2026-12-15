# frozen_string_literal: true
require 'fileutils'
require 'tmpdir'
require_relative '../../../scripts/audit_run'
require_relative 'inventories'
require_relative 'collector-cases'

source, output, run_id, started, revision, image = ARGV
layers = {
  'host' => ['phase-c.host.', PhaseCHostInventory.specs],
  'docker' => ['phase-c.docker.', PhaseCDockerInventory.specs],
  'network' => ['phase-c.collectors.', CollectorCases.inventory]
}.freeze

# Each component was executed in a new git-archive checkout in this run.
# These are distinct laboratory surfaces, not one verified VPS identity.
locations = {}
codes = {}
layers.each do |name, (prefix, _)|
  matches = Dir.glob(File.join(source, "#{prefix}*")).select { |p| File.directory?(p) && !File.symlink?(p) }
  locations[name] = matches.first if matches.size == 1
  codes[name] = Integer(File.read(File.join(source, "#{name}.harness-exit")).strip, 10)
end

cases = {
  'healthy' => [%w[hardened hardened healthy], 0],
  'noncompliant' => [%w[noncompliant noncompliant exposed], 2],
  'mixed' => [%w[noncompliant missing filtered], 1],
  'missing-exit' => [%w[noncompliant hardened healthy], 1],
  'missing-report' => [%w[noncompliant hardened healthy], 1],
  'duplicate-report' => [%w[noncompliant hardened healthy], 1],
  'outage' => [%w[outage noncompliant filtered], 1]
}
host_failures = %w[ssh-password-policy ssh-root-policy ssh-mode-policy apt-periodic-policy postgres-port-policy redis-port-policy firewall-default-policy postgres-config-policy redis-config-policy]
docker_failures = %w[docker-privilege-policy docker-publishing-policy]
network_failures = %w[provider-guard-policy ipv4-18080-policy ipv6-18080-policy]
filtered = %w[ipv4-18080-observed ipv4-18080-policy ipv6-18080-observed ipv6-18080-policy]
passed = true
cases.each do |scenario, (variants, code)|
  dir = Dir.mktmpdir("c4-#{scenario}-", source)
  begin
    specs = layers.each_with_index.map do |(name, (_, inventory)), i|
      if locations[name]
        %w[json exit].each do |ext|
          path = File.join(locations.fetch(name), "#{variants.fetch(i)}.#{ext}")
          FileUtils.cp(path, File.join(dir, "#{name}.#{ext}")) if File.file?(path) && !File.symlink?(path)
        end
      end
      { name: name, inventory: inventory, harness_exit: codes.fetch(name) }
    end
    case scenario
    when 'missing-exit' then FileUtils.rm_f(File.join(dir, 'host.exit'))
    when 'missing-report' then FileUtils.rm_f(File.join(dir, 'docker.json'))
    when 'duplicate-report'
      path = File.join(dir, 'docker.json')
      File.write(path, File.read(path).sub(/\A\s*\{/, '{"profiles":[],'))
    end
    run = { id: "#{run_id}-#{scenario}", parent_run_id: run_id, started_at: started,
      as_of: Date.today.iso8601, revision: revision, runtime_image: image, engine_version: '7.3.4',
      ruby_version: RUBY_VERSION, mode: 'fixture', scope: 'composite-laboratory-surfaces',
      target_identity: { host: 'isolated-ssh-containers', docker: 'runner-engine-fixtures',
        provider: 'http-simulator', network: 'runner-loopback' } }
    summary = AuditRun.finalize(directory: dir, run: run, stages: specs)
    AuditRun.write(dir, summary)
    FileUtils.cp(File.join(dir, 'summary.json'), File.join(output, "#{scenario}.summary.json"))
    expected = specs.flat_map { |s| s[:inventory] }.to_h { |i| [[i[:profile], i[:id]], 'PASS'] }
    if %w[noncompliant mixed missing-exit missing-report duplicate-report].include?(scenario)
      host_failures.each { |id| expected[['vps-host', id]] = 'FAIL' }
    end
    if %w[noncompliant outage].include?(scenario)
      docker_failures.each { |id| expected[['vps-docker', id]] = 'FAIL' }
    end
    network_failures.each { |id| expected[['vps-cloud-network', id]] = 'FAIL' } if scenario == 'noncompliant'
    if %w[mixed outage].include?(scenario)
      filtered.each { |id| expected[['vps-cloud-network', id]] = 'MISSING_EVIDENCE' }
    end
    expected.keys.select { |k| k.first == 'vps-docker' }.each { |k| expected[k] = 'ERROR' } if %w[mixed missing-report duplicate-report].include?(scenario)
    expected.keys.select { |k| k.first == 'vps-host' }.each { |k| expected[k] = 'ERROR' } if scenario == 'outage'
    actual = summary[:findings].reject { |i| i[:profile] == 'audit' }.to_h { |i| [[i[:profile], i[:id]], i[:status]] }
    valid = actual == expected && summary[:exit_code] == code && !summary[:full_compliance] &&
      summary[:confirmed_violation] == expected.value?('FAIL') && codes.values.all?(&:zero?)
    puts "#{valid ? 'PASS' : 'FAIL'} #{scenario}: canonical exit #{summary[:exit_code]}, #{summary[:counts]}"
    passed &&= valid
  ensure
    FileUtils.remove_entry(dir)
  end
end
exit(passed ? 0 : 1)
