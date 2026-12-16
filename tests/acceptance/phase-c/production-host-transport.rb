# frozen_string_literal: true
require 'base64'
require 'digest'
require 'fileutils'
require 'tmpdir'
require_relative '../../../scripts/production_host_transport'
require_relative '../../../scripts/production_host_execution'
require_relative '../../../scripts/production_runner'

# This harness only uses disposable internal networks created by C2.
checkout, work, artifacts, prefix = ARGV
abort 'fixture only' unless prefix&.match?(/\Avps-c2-[a-z0-9]+\z/) && ARGV.size == 4
root = Dir.mktmpdir('production-transport.', work)
bad_controls = %w[ssh-password-policy ssh-root-policy ssh-mode-policy apt-periodic-policy postgres-port-policy redis-port-policy firewall-default-policy postgres-config-policy redis-config-policy]

def run_case(checkout:, root:, artifacts:, prefix:, variant:, known_variant:, key_variant:, work:, expected:)
  known = File.join(work, known_variant, 'known_hosts')
  key = File.join(work, key_variant, 'client')
  blob = Base64.strict_decode64(File.read(known).split.fetch(2))
  pin = 'SHA256:' + Base64.strict_encode64(Digest::SHA256.digest(blob)).delete_suffix('=')
  contexts = YAML.safe_load_file(File.join(work, variant, 'inputs.yml')).fetch('ssh_contexts')
  config = {
    'targets' => {'production' => {'provider' => 'hetzner', 'policy' => 'strict',
      'ssh' => {'host' => 'phase-c-target', 'port' => 22, 'user' => 'audit', 'host_key_fingerprint' => pin}}},
    'policies' => {'strict' => {'ssh_contexts' => contexts}}
  }
  log = nil
  result = ProductionRunner.run(config: config, target_id: 'production', scope: 'host',
    artifacts_root: artifacts, mode: 'offline-fixture', bind_host: true, fixture_executor: lambda do |request|
      descriptor = request.fetch('ssh_binding')
      candidate = ProductionHostTransport.prepare(config: config, target_id: 'production',
        checkout: checkout, artifacts_root: root, private_key: key, known_hosts: known,
        binding_challenge: descriptor.fetch('challenge'))
      argv = candidate.fetch(:argv).dup
      index = argv.index('--network')
      abort 'unexpected network' unless index && argv[index + 1] == 'bridge'
      # Explicit fixture-only substitution; never exposed through the public CLI.
      argv[index + 1] = "#{prefix}-#{variant}"
      log = File.join(candidate.fetch(:directory), 'execution.log')
      execution = ProductionHostExecution.execute(candidate.merge(argv: argv), log: log)
      abort 'audit container cleanup unconfirmed' unless execution[:cleanup_confirmed]
      code = execution[:native_exit] || 255
      report_path = File.join(candidate.fetch(:reports), 'host.json')
      report = if File.exist?(report_path)
                 File.open(report_path, File::RDONLY | File::NOFOLLOW | File::NONBLOCK) do |file|
                   abort 'not an ordinary report' unless file.stat.file?
                   file.read(ProductionRunner::MAX_REPORT_BYTES + 1)
                 end
               end
      if expected != 1
        receipt = ProductionHostBinding.receipt(descriptor: descriptor, report: report, execution: execution)
        abort 'actual Cinc report lacks a valid SSH run binding' unless receipt
        other = ProductionHostBinding.descriptor(config: config, target_id: 'production', run_id: request.fetch('run_id'))
        abort 'replayed Cinc report accepted' if ProductionHostBinding.receipt(descriptor: other, report: report, execution: execution)
      end
      binding = report && ProductionRunner.fixture_binding(request, report, code)
      {report: report, native_exit: code, binding: binding, execution: execution}
    end)
  summary = result.fetch(:summary)
  abort "unexpected canonical exit: #{result.fetch(:exit_code)} expected #{expected}" unless result.fetch(:exit_code) == expected
  abort 'fixture scope violated' unless summary[:scope] == 'fixture-host' && summary[:full_compliance] == false
  [summary, log]
end

%w[hardened noncompliant].each do |variant|
  target = "#{prefix}-#{variant}"
  before = File.join(root, "#{variant}.before")
  after = File.join(root, "#{variant}.after")
  abort 'snapshot failed' unless system('docker', 'exec', target, '/opt/lab-snapshot.sh', out: before)
  expected = variant == 'hardened' ? 0 : 2
  summary, = run_case(checkout: checkout, root: root, artifacts: artifacts, prefix: prefix,
    variant: variant, known_variant: variant, key_variant: variant, work: work, expected: expected)
  wanted = ProductionHostInventory.specs.to_h do |s|
    [s[:id], expected == 2 && bad_controls.include?(s[:id]) ? 'FAIL' : 'PASS']
  end
  wanted[ProductionHostBinding::CONTROL] = 'PASS'
  actual = summary.fetch(:findings).to_h { |f| [f[:id], f[:status]] }
  abort "unexpected production host findings: #{actual.inspect}" unless actual == wanted
  abort 'snapshot failed' unless system('docker', 'exec', target, '/opt/lab-snapshot.sh', out: after)
  abort 'audit changed scoped fixture state' unless FileUtils.compare_file(before, after)
  puts "PASS production transport #{variant}: exact controls and unchanged scoped state"
end

[['noncompliant', 'hardened', /host.?key|fingerprint|HostKeyMismatch/i],
 ['hardened', 'noncompliant', /authentication|permission denied|AuthenticationFailed/i]].each do |known, key, diagnostic|
  summary, log = run_case(checkout: checkout, root: root, artifacts: artifacts, prefix: prefix,
    variant: 'hardened', known_variant: known, key_variant: key, work: work, expected: 1)
  abort 'untrusted connection produced findings' if summary.fetch(:findings).any? { |f| %w[PASS FAIL].include?(f[:status]) }
  abort 'missing actual transport rejection diagnostic' unless File.read(log).match?(diagnostic)
  puts 'PASS rejected untrusted SSH host/client key'
end

# Exercise the same boundary against an actual disposable container that
# exceeds the deadline. No SSH, external network, or private key is mounted.
image = File.read(File.join(checkout, 'runtime/cinc-image.txt')).strip
abort 'invalid image' unless ProductionHostTransport::IMAGE.match?(image)
timeout_dir = Dir.mktmpdir('timeout.', root)
candidate = { directory: timeout_dir, argv: ['docker', 'run', '--rm',
  '--pull=never', '--platform', 'linux/amd64', '--network', 'none',
  '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
  '--entrypoint', '/bin/sh', image, '-c', 'sleep 30'] }
execution = ProductionHostExecution.execute(candidate, timeout: 1)
abort "timeout boundary failed: #{execution.inspect}" unless execution == {
  native_exit: nil, state: 'timeout_or_signal', cleanup_confirmed: true }
puts 'PASS actual container timeout and verified cleanup'
