# frozen_string_literal: true
require_relative 'production_metadata_context'
require_relative 'production_provider_evidence'
require_relative 'production_inventory'
require_relative 'summarize'

# Internal admission only. The local runtime must own the immutable inputs,
# actual native reports, execution metadata and collected provider bytes.
# A receipt is a local provenance record, not a signature or attestation.
module ProductionCrossLayerBinding
  module_function
  MAX_RUN_AGE = 300

  def require_valid(condition)
    raise ArgumentError unless condition
  end

  def execution_valid?(execution)
    execution.is_a?(Hash) && execution[:state] == 'exited' &&
      execution[:cleanup_confirmed] == true &&
      execution[:native_exit].is_a?(Integer) && [0, 100, 101].include?(execution[:native_exit])
  end

  def native_findings(raw, execution, specs, as_of)
    require_valid(execution_valid?(execution))
    require_valid(raw.is_a?(String) && raw.bytesize.between?(1, ProductionHostBinding::MAX_BYTES))
    report = AuditStrictJSON.parse(raw)
    profiles = report.fetch('profiles')
    require_valid(profiles.is_a?(Array) && profiles.size == 1 && profiles.first.fetch('name') == specs.first.fetch(:profile))
    controls = profiles.first.fetch('controls')
    require_valid(controls.is_a?(Array) && controls.size == specs.size &&
      controls.map { |control| control.fetch('id') }.sort == specs.map { |spec| spec.fetch(:id) }.sort)
    require_valid(controls.all? { |control| [nil, {}].include?(control['waiver_data']) })
    findings = AuditSummary.normalize(report: report, expected: specs, native_exit: execution.fetch(:native_exit), as_of: as_of)
    require_valid(findings.size == specs.size)
    # Ordinary integrity gate failures are legitimate observations. Unexpected
    # coverage, invalid dependencies and malformed reports are not.
    require_valid(findings.all? do |finding|
      case finding.fetch(:status)
      when 'PASS', 'FAIL' then finding.fetch(:reason) == 'native_result'
      when 'ERROR', 'MISSING_EVIDENCE' then %w[gate_failed blocked_by_verified_gate].include?(finding.fetch(:reason))
      else false
      end
    end)
    findings.to_h { |finding| [finding.fetch(:id), finding.fetch(:status)] }
  end

  def metadata_state(raw, execution, context, as_of)
    specs = ProductionMetadataContext.specs(context)
    statuses = native_findings(raw, execution, specs, as_of)
    case specs.map { |spec| statuses.fetch(spec.fetch(:id)) }
    when %w[PASS PASS PASS] then :valid
    when %w[PASS PASS MISSING_EVIDENCE] then :missing
    else :error
    end
  end

  def classify(config:, target_id:, descriptor:, started_at:, host_report:, host_execution:,
               metadata_report:, metadata_execution:, provider_evidence:, max_ttl_seconds: 60, now: Time.now.utc)
    ProductionConfig.object(descriptor, %w[run_id target_id host port user fingerprint nonce challenge])
    require_valid(descriptor['target_id'] == target_id &&
      ProductionConfig.matches(target_id, ProductionConfig::ID) &&
      ProductionConfig.matches(descriptor['run_id'], ProductionHostBinding::RUN_ID) &&
      ProductionConfig.matches(descriptor['nonce'], ProductionHostBinding::HEX))
    target = config.fetch('targets').fetch(target_id)
    metadata = ProductionMetadataContext.build(descriptor: descriptor, target: target)
    # The expected provider identity and context are reconstructed from the
    # trusted configuration, never from an evidence envelope or a receipt.
    provider = ProductionProviderEvidence.context(target: target, run_id: descriptor.fetch('run_id'),
      started_at: started_at, max_ttl_seconds: max_ttl_seconds)
    start = ProductionProviderEvidence.validate_context(provider)
    require_valid(now.is_a?(Time) && now >= start)
    as_of = start.to_date

    require_valid(execution_valid?(host_execution))
    host_receipt = ProductionHostBinding.receipt(descriptor: descriptor, report: host_report, execution: host_execution)
    require_valid(host_receipt)
    host_specs = ProductionHostInventory.specs + [ProductionHostBinding.spec(descriptor)]
    host = native_findings(host_report, host_execution, host_specs, as_of)
    require_valid(host.fetch(ProductionHostBinding::CONTROL) == 'PASS')
    metadata_status = metadata_state(metadata_report, metadata_execution, metadata, as_of)
    provider_status, = ProductionProviderEvidence.classify(provider_evidence, context: provider, now: now)

    # Evaluate both independent observations before handling missing/stale
    # evidence so a positive contradiction cannot be hidden by absence.
    return [:error, {}] if [metadata_status, provider_status].include?(:error)
    return [:missing, {}] if [metadata_status, provider_status].include?(:missing) || now - start > MAX_RUN_AGE
    [:valid, {
      'schema_version' => 1, 'binding' => 'pinned-ssh-hetzner-metadata-v1',
      'run_id' => descriptor.fetch('run_id'), 'target_id' => target_id,
      'host_challenge' => descriptor.fetch('challenge'), 'metadata_challenge' => metadata.fetch('challenge'),
      'target_identity' => provider.fetch('target_identity'), 'verified_at' => now.utc.iso8601(6),
      'host_report_sha256' => host_receipt.fetch('report_sha256'),
      'host_native_exit' => host_execution.fetch(:native_exit),
      'metadata_report_sha256' => Digest::SHA256.hexdigest(metadata_report),
      'metadata_native_exit' => metadata_execution.fetch(:native_exit),
      'provider_evidence_sha256' => Digest::SHA256.hexdigest(provider_evidence)
    }]
  rescue StandardError
    # Never return arbitrary report content or exception text in a receipt.
    [:error, {}]
  end
end
