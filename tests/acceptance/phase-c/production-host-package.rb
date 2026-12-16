# frozen_string_literal: true
require 'base64'
require 'digest'
require 'open3'
require_relative '../../../scripts/production_host_execution'
require_relative '../../../scripts/production_host_finalize'

# Only the existing disposable C2 fixture networks are authorized here.
checkout, work, artifacts, prefix = ARGV
abort 'fixture only' unless ARGV.size == 4 && prefix.match?(/\Avps-c2-[a-z0-9]+\z/)
image = File.read(File.join(checkout, 'runtime/cinc-image.txt')).strip
abort 'invalid runtime image' unless ProductionHostTransport::IMAGE.match?(image)
base = ['docker', 'run', '--rm', '--pull=never', '--platform', 'linux/amd64',
  '--user', "#{Process.uid}:#{Process.gid}", '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '-e', 'HOME=/tmp']
mount = ->(source, target, readonly = true) { ProductionHostTransport.mount(source, target, readonly: readonly) }
embedded = base + ['--network', 'none'] + mount.call(checkout, '/repo') + ['--entrypoint', '/opt/cinc-auditor/embedded/bin/ruby']
# Mounts must precede the image; the repository and all inputs are read-only.
root = Dir.mktmpdir('package-acceptance.', work)
bad = %w[ssh-password-policy ssh-root-policy ssh-mode-policy apt-periodic-policy postgres-port-policy redis-port-policy firewall-default-policy postgres-config-policy redis-config-policy]

[['hardened', 'hardened', 0], ['noncompliant', 'noncompliant', 2], ['hardened', 'noncompliant', 1]].each do |variant, known_variant, expected|
  known = File.join(work, known_variant, 'known_hosts')
  key = File.join(work, variant, 'client')
  blob = Base64.strict_decode64(File.read(known).split.fetch(2))
  fingerprint = 'SHA256:' + Base64.strict_encode64(Digest::SHA256.digest(blob)).delete_suffix('=')
  contexts = YAML.safe_load_file(File.join(work, variant, 'inputs.yml')).fetch('ssh_contexts')
  inventory = { 'schema_version' => 1, 'targets' => { 'production' => {
    'provider' => 'hetzner', 'policy' => 'strict', 'ssh' => { 'host' => 'phase-c-target', 'port' => 22,
      'user' => 'audit', 'host_key_fingerprint' => fingerprint }, 'cloud' => { 'project_id' => 1,
      'server_id' => 2, 'public_ipv4' => '192.0.2.20', 'public_ipv6' => nil, 'public_ipv6_prefix' => nil } } } }
  policy = { 'schema_version' => 1, 'policies' => { 'strict' => { 'ssh_contexts' => contexts, 'allowed_public_tcp_ports' => [22] } } }
  case_dir = Dir.mktmpdir('case.', root)
  inventory_path = File.join(case_dir, 'inventory.yml')
  policy_path = File.join(case_dir, 'policy.yml')
  ProductionHostTransport.write(inventory_path, YAML.dump(inventory))
  ProductionHostTransport.write(policy_path, YAML.dump(policy))
  planner = embedded + mount.call(inventory_path, '/inventory.yml') + mount.call(policy_path, '/policy.yml') +
    mount.call(known, '/known_hosts') + mount.call(artifacts, '/artifacts', false) + [image,
      '/repo/scripts/production_host_package.rb', 'prepare', '/inventory.yml', '/policy.yml', 'production', '/artifacts', '/known_hosts']
  prepare = lambda do
    name = IO.popen(planner, &:read).strip
    abort 'embedded planner failed' unless $?.success? && name.match?(/\Aproduction-host\.[0-9a-f]{24}\z/)
    File.join(artifacts, name)
  end
  directory = prepare.call
  network = "#{prefix}-#{variant}"
  abort 'fixture network not isolated' unless IO.popen(['docker', 'network', 'inspect', '--format', '{{.Internal}}', network], &:read).strip == 'true' && $?.success?
  before = File.join(case_dir, 'before')
  after = File.join(case_dir, 'after')
  abort 'snapshot failed' unless system('docker', 'exec', network, '/opt/lab-snapshot.sh', out: before)
  argv = base + ['--network', network] + mount.call(File.join(directory, 'config'), '/keys') +
    mount.call(key, '/client-key') + mount.call(File.join(directory, 'config/known_hosts'), '/etc/ssh/ssh_known_hosts') +
    mount.call(File.join(checkout, 'profiles/host'), '/profile') + mount.call(File.join(directory, 'reports'), '/artifacts', false) +
    [image, 'exec', '/profile', '-t', 'ssh://production', '--config', '/keys/config.json', '--input-file', '/keys/inputs.yml',
     '--no-create-lockfile', '--reporter', 'json:/artifacts/host.json']
  e = ProductionHostExecution.execute({ directory: directory, argv: argv })
  abort 'container cleanup unconfirmed' unless e[:cleanup_confirmed]
  finalize = lambda do |dir|
    run_id = File.basename(dir).split('.').last
    args = [e.fetch(:state), e[:native_exit]&.to_s || 'none', 'yes']
    system(*(embedded + mount.call(dir, '/audit', false) + [image, '/repo/scripts/production_host_finalize.rb', '/audit', run_id, *args]))
    [$?.exitstatus, JSON.parse(File.read(File.join(dir, 'summary.json')))]
  end
  code, summary = finalize.call(directory)
  abort 'unexpected package verdict' unless code == expected && summary['exit_code'] == expected && summary['scope'] == 'host' && summary['full_compliance'] == false
  if expected == 1
    abort 'untrusted report admitted' if summary['findings'].any? { |f| %w[PASS FAIL].include?(f['status']) }
  else
    wanted = ProductionHostInventory.specs.to_h { |s| [s[:id], expected == 2 && bad.include?(s[:id]) ? 'FAIL' : 'PASS'] }
    wanted[ProductionHostBinding::CONTROL] = 'PASS'
    abort 'wrong controls' unless summary['findings'].to_h { |f| [f['id'], f['status']] } == wanted
    receipt = JSON.parse(File.read(File.join(directory, 'raw/ssh-binding.json')))
    abort 'wrong report digest' unless receipt['report_sha256'] == Digest::SHA256.file(File.join(directory, 'host.json')).hexdigest
    replay = prepare.call
    FileUtils.cp(File.join(directory, 'reports/host.json'), File.join(replay, 'reports/host.json'))
    replay_code, replay_summary = finalize.call(replay)
    abort 'replayed native report admitted' unless replay_code == 1 && replay_summary['exit_code'] == 1 &&
      replay_summary['findings'].none? { |f| %w[PASS FAIL].include?(f['status']) } && !File.exist?(File.join(replay, 'host.json'))
    puts 'PASS offline embedded finalizer rejects replayed native report'
  end
  abort 'snapshot failed' unless system('docker', 'exec', network, '/opt/lab-snapshot.sh', out: after)
  abort 'scoped state changed' unless FileUtils.compare_file(before, after)
  puts "PASS embedded package #{variant}/#{known_variant}: canonical exit #{expected}, unchanged scoped state"
  # Exercise the actual public dispatcher and Bash runtime. The fixture-only
  # Docker shim substitutes the verified isolated network for default bridge.
  script = File.join(checkout, 'bin/baselinectl')
  # These fixtures contain only synthetic inputs. Record bounded Docker
  # error diagnostics in the test's private scratch area, never in the
  # production runtime or on an actual server.
  docker = ENV.fetch('PATH').split(File::PATH_SEPARATOR).map { |dir| File.join(dir, 'docker') }.find { |file| File.file?(file) && File.executable?(file) }
  abort 'Docker executable unavailable' unless docker
  shim = Dir.mktmpdir('docker-diagnostics.', case_dir)
  trace = File.join(shim, 'trace')
  wrapper = File.join(shim, 'docker')
  File.write(wrapper, <<~'SH')
    #!/usr/bin/env bash
    set -u
    err=$(mktemp "$BASELINE_FIXTURE_TRACE/err.XXXXXXXX")
    trap 'rm -f -- "$err"' EXIT
    rc=0
    args=("$@")
    if [[ $1 == create ]]; then
      count=0
      for ((i=1; i < ${#args[@]}; i++)); do
        if [[ ${args[i]} == --network ]]; then
          ((count+=1))
          case "${args[i+1]-}" in
            bridge) args[i+1]=$BASELINE_FIXTURE_NETWORK; printf 'isolated\n' >> "$BASELINE_FIXTURE_TRACE/network" ;;
            none) ;;
            *) exit 99 ;;
          esac
        fi
      done
      [[ $count == 1 ]] || exit 99
    fi
    "$BASELINE_REAL_DOCKER" "${args[@]}" 2>"$err" || rc=$?
    cat "$err" >&2
    if [[ $rc != 0 ]]; then
      printf '%s rc=%s\n' "$1" "$rc" >> "$BASELINE_FIXTURE_TRACE/trace"
      head -c 2048 "$err" >> "$BASELINE_FIXTURE_TRACE/trace"
      printf '\n' >> "$BASELINE_FIXTURE_TRACE/trace"
    fi
    exit "$rc"
  SH
  File.chmod(0o700, wrapper)
  env = { 'PATH' => "#{shim}:#{ENV.fetch('PATH')}", 'BASELINE_REAL_DOCKER' => File.realpath(docker),
          'BASELINE_FIXTURE_TRACE' => shim, 'BASELINE_FIXTURE_NETWORK' => network }
  stdout, stderr, status = Open3.capture3(env, 'bash', script, 'audit', 'production', '--scope', 'host',
    '--inventory', inventory_path, '--policy', policy_path, '--ssh-key', key, '--known-hosts', known, '--artifacts', artifacts)
  network_trace = File.join(shim, 'network')
  abort 'public CLI did not use the isolated fixture transport exactly once' unless File.file?(network_trace) && File.read(network_trace) == "isolated\n"
  unless status.exitstatus == expected
    warn stderr.byteslice(0, 1024)
    warn File.read(trace, 8192) if File.file?(trace)
    abort "Bash runtime exit mismatch: expected #{expected}, got #{status.exitstatus.inspect}"
  end
  summary_path = stdout.strip
  abort 'invalid Bash runtime summary path' unless summary_path.start_with?(artifacts + '/') &&
    summary_path.end_with?('/summary.json') && File.file?(summary_path) && !File.symlink?(summary_path)
  actual = JSON.parse(File.read(summary_path))
  abort 'Bash runtime summary mismatch' unless actual['exit_code'] == expected && actual['scope'] == 'host' &&
    actual['full_compliance'] == false &&
    actual['findings'].to_h { |f| [f['id'], f['status']] } == summary['findings'].to_h { |f| [f['id'], f['status']] }
  abort 'Bash runtime diagnostics unexpectedly exposed' unless stderr.empty?
  abort 'snapshot failed' unless system('docker', 'exec', network, '/opt/lab-snapshot.sh', out: after)
  abort 'Bash runtime changed scoped state' unless FileUtils.compare_file(before, after)
  puts "PASS public host CLI #{variant}/#{known_variant}: canonical exit #{expected}, unchanged scoped state (isolated fixture network)"
end
