# frozen_string_literal: true
require 'base64'
require 'open3'
require_relative '../../../scripts/production_metadata_context'
require_relative '../../../scripts/production_host_transport'
require_relative '../../../scripts/production_host_execution'
require_relative '../../../scripts/summarize'
require_relative '../../../scripts/production_cross_layer_binding'
require_relative '../../../scripts/production_provider_report_binding'

# The fixture-only curl replacement prevents *any* metadata HTTP request.
# Actual SSH, Cinc controls and native report normalization are exercised.
checkout, work, artifacts, prefix = ARGV
abort 'fixture only' unless ARGV.size == 4 && prefix.match?(/\Avps-c2-[a-z0-9]+\z/)
network = "#{prefix}-hardened"
inspect = lambda do |*args|
  stdout, _, status = Open3.capture3('docker', *args)
  abort 'fixture inspect failed' unless status.success?
  JSON.parse(stdout).fetch(0)
end
net = inspect.call('network', 'inspect', network)
fixture = inspect.call('container', 'inspect', network)
abort 'fixture not isolated' unless net['Internal'] == true && net.fetch('Containers').values.map { |c| c.fetch('Name') } == [network] && (fixture.dig('HostConfig', 'PortBindings') || {}).empty?
image = File.read(File.join(checkout, 'runtime/cinc-image.txt')).strip
abort 'invalid runtime' unless ProductionHostTransport::IMAGE.match?(image)
stub = <<~'SH'
  #!/usr/bin/env bash
  set -eu
  [[ $# == 17 ]] || exit 2
  [[ $1 == -q && $2 == --noproxy && $3 == '*' && $4 == --proto && $5 == '=http' && $6 == --connect-timeout && $7 == 2 && $8 == --max-time && $9 == 4 ]] || exit 2
  shift 9
  [[ $1 == --max-filesize && $2 == 128 && $3 == --silent && $4 == --fail && $5 == --write-out && $6 == '\n%{http_code}' && $7 == -- ]] || exit 2
  mode=$(cat /opt/lab-metadata-mode)
  case "$8" in
    http://169.254.169.254/hetzner/v1/metadata/instance-id)
      case "$mode" in missing) exit 7 ;; mismatch) printf '43\n200' ;; malformed) printf 'SECRET-CANARY\n200' ;; match) printf '42\n200' ;; *) exit 2 ;; esac ;;
    http://169.254.169.254/hetzner/v1/metadata/public-ipv4) printf '192.0.2.42\n200' ;;
    *) exit 2 ;;
  esac
SH
# Modify only this disposable fixture after all other host acceptance cases.
_stdout, _stderr, status = Open3.capture3('docker', 'exec', '-i', network, 'sh', '-c', 'cat > /tmp/lab-curl; install -m 755 /tmp/lab-curl /usr/bin/curl; rm /tmp/lab-curl', stdin_data: stub)
abort 'fixture stub installation failed' unless status.success?
root = Dir.mktmpdir('metadata-ssh.', work)
known = File.join(work, 'hardened', 'known_hosts')
blob = Base64.strict_decode64(File.read(known).split.fetch(2))
pin = 'SHA256:' + Base64.strict_encode64(Digest::SHA256.digest(blob)).delete_suffix('=')
contexts = YAML.safe_load_file(File.join(work, 'hardened', 'inputs.yml')).fetch('ssh_contexts')
target = { 'provider' => 'hetzner', 'policy' => 'strict', 'ssh' => { 'host' => 'phase-c-target', 'port' => 2222, 'user' => 'audit', 'host_key_fingerprint' => pin },
  'cloud' => { 'server_id' => 42, 'public_ipv4' => '192.0.2.42', 'public_ipv6' => nil, 'public_ipv6_prefix' => nil } }
config = { 'targets' => { 'production' => target }, 'policies' => { 'strict' => { 'ssh_contexts' => contexts, 'allowed_public_tcp_ports' => [443] } } }
M = ProductionMetadataContext
cases = { 'match' => [0, %w[PASS PASS PASS]], 'missing' => [3, %w[PASS PASS MISSING_EVIDENCE]],
  'mismatch' => [1, %w[PASS ERROR ERROR]], 'malformed' => [1, %w[PASS ERROR ERROR]] }
cases.each do |mode, (expected, statuses)|
  abort 'fixture mode failed' unless system('docker', 'exec', network, 'sh', '-c', 'printf "%s\n" "$1" > /opt/lab-metadata-mode; chmod 644 /opt/lab-metadata-mode', '_', mode)
  case_dir = Dir.mktmpdir('case.', root)
  started_at = Time.now.utc.iso8601(6)
  descriptor = ProductionHostBinding.descriptor(config: config, target_id: 'production', run_id: SecureRandom.hex(12))
  context = M.build(descriptor: descriptor, target: target)
  inputs = Dir.mktmpdir('input.', case_dir)
  ProductionHostTransport.write(File.join(inputs, 'context.json'), JSON.generate(context))
  candidate = ProductionHostTransport.prepare(config: config, target_id: 'production', checkout: checkout, artifacts_root: case_dir,
    private_key: File.join(work, 'hardened', 'client'), known_hosts: known)
  argv = candidate.fetch(:argv).dup
  network_index = argv.index('--network')
  abort 'unexpected transport' unless argv[network_index + 1] == 'bridge'
  argv[network_index + 1] = network
  mount_index = argv.index("type=bind,src=#{checkout}/profiles/host,dst=/profile,readonly")
  abort 'unexpected profile mount' unless mount_index
  argv[mount_index] = "type=bind,src=#{checkout}/profiles/provider-ssh-identity,dst=/profile,readonly"
  argv.slice!(argv.index('--input-file'), 2)
  argv.insert(argv.index(image), *ProductionHostTransport.mount(checkout, '/repo'), *ProductionHostTransport.mount(inputs, '/identity-input'))
  before = File.join(case_dir, 'before'); after = File.join(case_dir, 'after')
  abort 'snapshot failed' unless system('docker', 'exec', network, '/opt/lab-snapshot.sh', out: before)
  # A distinct real host report from the very same trusted SSH descriptor.
  # Never reuse the metadata reporter path as a host report.
  host_candidate = ProductionHostTransport.prepare(config: config, target_id: 'production', checkout: checkout, artifacts_root: case_dir,
    private_key: File.join(work, 'hardened', 'client'), known_hosts: known, binding_challenge: descriptor.fetch('challenge'))
  host_argv = host_candidate.fetch(:argv).dup
  host_network_index = host_argv.index('--network')
  abort 'unexpected host network' unless host_network_index && host_argv[host_network_index + 1] == 'bridge'
  host_argv[host_network_index + 1] = network
  host_execution = ProductionHostExecution.execute(host_candidate.merge(argv: host_argv))
  host_raw = File.read(File.join(host_candidate.fetch(:reports), 'host.json'), ProductionHostBinding::MAX_BYTES + 1)
  execution = ProductionHostExecution.execute(candidate.merge(argv: argv))
  abort 'metadata execution failed' unless execution[:state] == 'exited' && execution[:cleanup_confirmed]
  raw = File.read(File.join(candidate.fetch(:reports), 'host.json'))
  abort 'raw metadata leaked' if raw.include?('SECRET-CANARY')
  report = AuditStrictJSON.parse(raw)
  findings = AuditSummary.normalize(report: report, expected: M.specs(context), native_exit: execution[:native_exit], as_of: Date.today)
  actual = findings.map { |f| [f[:id], f[:status]] }
  wanted = M.specs(context).map { |s| s[:id] }.zip(statuses)
  code = AuditSummary.aggregate(findings, scope: 'metadata-fixture')[:exit_code]
  abort "metadata mismatch #{mode}: #{actual.inspect}, exit #{code}" unless actual == wanted && code == expected
  # No provider network call: use independently constructed synthetic API
  # evidence, but require the actual host and metadata native SSH reports.
  provider = { 'schema_version' => 1, 'collector' => ProductionProviderEvidence::COLLECTOR,
    'run_id' => descriptor.fetch('run_id'), 'collected_at' => Time.now.utc.iso8601(6),
    'ttl_seconds' => 60, 'status' => 'ok',
    'target_identity' => { 'provider_server_id' => 42, 'public_ipv4' => '192.0.2.42', 'public_ipv6_prefix' => nil },
    'scope' => { 'complete' => true, 'resource' => 'server-firewalls' }, 'data' => { 'firewalls' => [] } }
  arguments = { config: config, target_id: 'production', descriptor: descriptor, started_at: started_at,
    host_report: host_raw, host_execution: host_execution, metadata_report: raw, metadata_execution: execution,
    provider_evidence: JSON.generate(provider) }
  state, receipt = ProductionCrossLayerBinding.classify(**arguments)
  wanted_state = { 'match' => :valid, 'missing' => :missing, 'mismatch' => :error, 'malformed' => :error }.fetch(mode)
  abort "cross-layer admission mismatch #{mode}: #{state}" unless state == wanted_state
  if state == :valid
    abort 'cross-layer digest mismatch' unless receipt.fetch('host_report_sha256') == Digest::SHA256.hexdigest(host_raw) &&
      receipt.fetch('metadata_report_sha256') == Digest::SHA256.hexdigest(raw) &&
      receipt.fetch('provider_evidence_sha256') == Digest::SHA256.hexdigest(arguments.fetch(:provider_evidence))
    stale = provider.merge('run_id' => 'previous')
    abort 'stale provider admitted' unless ProductionCrossLayerBinding.classify(**arguments.merge(provider_evidence: JSON.generate(stale))) == [:missing, {}]
    wrong = stale.merge('target_identity' => provider.fetch('target_identity').merge('provider_server_id' => 43))
    abort 'wrong provider admitted' unless ProductionCrossLayerBinding.classify(**arguments.merge(provider_evidence: JSON.generate(wrong))) == [:error, {}]
    puts 'PASS cross-layer stale and mismatched provider rejection'
    # The offline provider verifier consumes the exact same bytes later
    # checked by the report admission boundary. No SSH key or token is mounted.
    healthy = provider.merge('data' => { 'firewalls' => [{ 'id' => 10, 'status' => 'applied', 'rules' => [
      { 'direction' => 'in', 'protocol' => 'tcp', 'port' => '443', 'source_ips' => ['0.0.0.0/0', '::/0'] }
    ] }] })
    [[provider, 100], [healthy, 0]].each do |evidence, expected_native|
      run_arguments = arguments.merge(provider_evidence: JSON.generate(evidence))
      prepared = ProductionProviderReportBinding.prepare(**run_arguments.slice(:config, :target_id, :descriptor, :started_at, :provider_evidence))
      verification = Dir.mktmpdir('provider-verify.', case_dir)
      provider_inputs = Dir.mktmpdir('inputs.', verification)
      provider_outputs = Dir.mktmpdir('reports.', verification)
      prepared.fetch(:inputs).each do |name, bytes|
        ProductionHostTransport.write(File.join(provider_inputs, "#{name}.json"), bytes)
      end
      ProductionHostTransport.write(File.join(provider_inputs, 'binding.yml'), YAML.dump('provider_binding_nonce' => prepared.fetch(:nonce)))
      provider_argv = ['docker', 'run', '--rm', '--pull=never', '--platform', 'linux/amd64', '--user', "#{Process.uid}:#{Process.gid}",
        '--network', 'none', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '-e', 'HOME=/tmp']
      provider_argv += ProductionHostTransport.mount(checkout, '/repo')
      provider_argv += ProductionHostTransport.mount(provider_inputs, '/provider-input')
      provider_argv += ProductionHostTransport.mount(provider_outputs, '/artifacts', readonly: false)
      provider_argv += [image, 'exec', '/repo/profiles/provider-production', '--input-file', '/provider-input/binding.yml',
        '--no-create-lockfile', '--reporter', 'json:/artifacts/provider.json']
      provider_execution = ProductionHostExecution.execute({ directory: verification, argv: provider_argv }, log: File.join(verification, 'fixture.log'))
      abort "provider verifier failed: #{provider_execution.inspect}" unless provider_execution[:native_exit] == expected_native && provider_execution[:cleanup_confirmed]
      provider_raw = File.read(File.join(provider_outputs, 'provider.json'), ProductionHostBinding::MAX_BYTES + 1)
      admission = run_arguments.merge(provider_report: provider_raw, provider_execution: provider_execution)
      bound_state, bound_receipt = ProductionProviderReportBinding.classify(**admission)
      abort 'native provider report not admitted' unless bound_state == :valid && bound_receipt.fetch('provider_report_sha256') == Digest::SHA256.hexdigest(provider_raw)
      specs = ProductionProviderInventory.specs(binding_challenge: prepared.fetch(:challenge))
      findings = ProductionCrossLayerBinding.native_findings(provider_raw, provider_execution, specs, Date.today)
      expected = specs.to_h { |spec| [spec.fetch(:id), 'PASS'] }
      expected['provider-firewall-attached'] = 'FAIL' if expected_native == 100
      abort 'bound provider controls mismatch' unless findings == expected
      changed = JSON.parse(JSON.generate(config))
      changed['policies']['strict']['allowed_public_tcp_ports'] = [80]
      abort 'changed policy admitted' unless ProductionProviderReportBinding.classify(**admission.merge(config: changed)) == [:error, {}]
      abort 'changed provider bytes admitted' unless ProductionProviderReportBinding.classify(**admission.merge(provider_evidence: admission.fetch(:provider_evidence) + "\n")) == [:error, {}]
      puts "PASS provider report binding native #{expected_native}: exact controls and changed inputs rejected"
    end
  else
    abort 'invalid cross-layer receipt' unless receipt == {}
  end
  puts "PASS cross-layer admission #{mode}: #{state}"
  if mode == 'match'
    other = M.build(descriptor: ProductionHostBinding.descriptor(config: config, target_id: 'production', run_id: descriptor.fetch('run_id')), target: target)
    replay = AuditSummary.normalize(report: report, expected: M.specs(other), native_exit: execution[:native_exit], as_of: Date.today)
    abort 'replay accepted' unless AuditSummary.aggregate(replay, scope: 'metadata-fixture')[:exit_code] == 1 && replay.none? { |f| f[:status] == 'PASS' }
    puts 'PASS metadata replay rejected'
  end
  abort 'snapshot failed' unless system('docker', 'exec', network, '/opt/lab-snapshot.sh', out: after)
  abort 'metadata observation changed scoped fixture state' unless FileUtils.compare_file(before, after)
  puts "PASS metadata SSH #{mode}: canonical #{code}, exact controls, unchanged scoped state"
end
