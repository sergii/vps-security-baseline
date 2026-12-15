# frozen_string_literal: true
require 'tmpdir'
require 'fileutils'
require_relative 'identity-reports'

module AllStageReports
  module_function
  LAYERS = %w[docker provider network].freeze
  STAGES = %w[host docker provider network].freeze
  PROFILE = 'vps-bound-observation'

  def inventory(layer)
    return IdentityReports::INVENTORY if layer == 'host'
    integrity = "#{layer}-bound-integrity"
    available = "#{layer}-bound-available"
    [
      [integrity, "#{layer} bound observation integrity has no contradiction", :integrity, []],
      [available, "#{layer} bound observation availability matches the trusted target", :availability, [integrity]],
      ["#{layer}-bound-policy", "#{layer} private laboratory policy is satisfied", nil, [integrity, available]]
    ].map do |id, label, gate, dependencies|
      spec = { profile: PROFILE, id: id, layer: layer, required: true, assertion_count: 1, assertion_labels: [[label]] }
      spec[:gate] = gate if gate
      spec[:requires] = dependencies.map { |dep| [PROFILE, dep] } unless dependencies.empty?
      spec
    end
  end

  def seal(dir, layer)
    abort 'unknown layer' unless LAYERS.include?(layer)
    d = IdentityCases.read(dir, 'descriptor.json')
    observation = IdentityCases.read(dir, "#{layer}.policy.json")
    raw = AuditRun.bounded_read(File.join(dir, "#{layer}.json.report"), AuditRun::MAX_REPORT_BYTES)
    native = Integer(AuditRun.bounded_read(File.join(dir, "#{layer}.exit"), 32), 10)
    receipt = ReportBinding.receipt(descriptor: d, stage: layer, evidence: observation.fetch('identity'),
      report_sha256: Digest::SHA256.hexdigest(raw), native_exit: native)
    IdentityCases.write(dir, "#{layer}.binding.json", receipt)
  end

  def copy_stage(root, variant, stage, dir)
    source = File.join(root, variant)
    report = stage == 'host' ? 'host.json' : "#{stage}.json.report"
    FileUtils.cp(File.join(source, report), File.join(dir, "#{stage}.json"))
    %w[exit binding.json].each { |ext| FileUtils.cp(File.join(source, "#{stage}.#{ext}"), dir) }
  end

  def verify(root, output)
    cases = {
      'all-bound-healthy' => ['a', 0],
      'all-bound-violations' => ['b', 2],
      'all-bound-swapped-docker' => ['b', 1],
      'all-bound-swapped-provider' => ['b', 1],
      'all-bound-swapped-network' => ['b', 1],
      'all-bound-missing-provider' => ['a', 3],
      'all-bound-wrong-layer' => ['b', 1],
      'all-bound-mixed' => ['b', 1],
      'all-bound-wrong-run' => ['a', 1],
      'all-bound-missing-stage' => ['a', 1]
    }
    cases.each do |name, (variant, code)|
      Dir.mktmpdir('all-bound-', root) do |dir|
        d = IdentityCases.read(File.join(root, variant), 'descriptor.json')
        stages = STAGES.map { |stage| { name: stage, inventory: inventory(stage) } }
        STAGES.each { |stage| copy_stage(root, variant, stage, dir) }
        expected = stages.flat_map { |s| s[:inventory] }.to_h { |i| [i[:id], 'PASS'] }
        if variant == 'b'
          %w[native-ssh-mode-policy provider-bound-policy network-bound-policy].each { |id| expected[id] = 'FAIL' }
        end
        blocked = {}
        case name
        when /\Aall-bound-swapped-(.+)\z/
          stage = Regexp.last_match(1)
          copy_stage(root, 'a', stage, dir)
          blocked[stage] = 'ERROR'
        when 'all-bound-missing-provider'
          File.unlink(File.join(dir, 'provider.binding.json'))
          blocked['provider'] = 'MISSING_EVIDENCE'
        when 'all-bound-wrong-layer'
          receipt = IdentityCases.read(dir, 'docker.binding.json')
          receipt['identity'] = IdentityCases.read(dir, 'provider.binding.json').fetch('identity')
          IdentityCases.write(dir, 'docker.binding.json', receipt)
          blocked['docker'] = 'ERROR'
        when 'all-bound-mixed'
          copy_stage(root, 'a', 'docker', dir)
          File.unlink(File.join(dir, 'provider.binding.json'))
          blocked.merge!('docker' => 'ERROR', 'provider' => 'MISSING_EVIDENCE')
        when 'all-bound-missing-stage'
          stages.reject! { |stage| stage[:name] == 'network' }
          inventory('network').each { |i| expected.delete(i[:id]) }
        when 'all-bound-wrong-run'
          STAGES.each { |stage| blocked[stage] = 'ERROR' }
        end
        blocked.each { |stage, status| inventory(stage).each { |i| expected[i[:id]] = status } }
        run = { mode: 'fixture', scope: 'bound-all-stage-private-lab', as_of: Date.today.iso8601,
          id: name == 'all-bound-wrong-run' ? 'wrong-run' : d.fetch('run_id'), binding_descriptor: d }
        result = AuditRun.finalize(directory: dir, run: run, stages: stages)
        actual = result[:findings].reject { |i| i[:profile] == 'audit' }.to_h { |i| [i[:id], i[:status]] }
        valid = actual == expected && result[:exit_code] == code && !result[:full_compliance] &&
          result[:confirmed_violation] == expected.value?('FAIL') &&
          result[:run][:stages].all? { |s| s[:binding] == ({'ERROR' => 'error', 'MISSING_EVIDENCE' => 'missing'}[blocked[s[:name]]] || 'valid') }
        raise "#{name}: expected #{expected}, got #{actual}, exit #{result[:exit_code]}" unless valid
        # The descriptor contains only scoped fixture identity, not key bytes.
        IdentityCases.write(output, "#{name}.summary.json", result)
        puts "PASS #{name}: exact all-stage outcomes, canonical exit #{code}"
      end
    end
  end
end

if $PROGRAM_NAME == __FILE__
  mode, dir, arg = ARGV
  case mode
  when 'seal' then AllStageReports.seal(dir, arg)
  when 'verify' then AllStageReports.verify(dir, arg)
  else abort 'unknown operation'
  end
end
