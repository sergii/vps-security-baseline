# frozen_string_literal: true

require 'digest'
require 'time'
require_relative 'summarize'
require_relative 'strict_json'

# Finalization of independent stages. The inventory and run descriptor come
# from trusted configuration, never from the reports under examination.
module AuditRun
  module_function
  MAX_REPORT_BYTES = 16 * 1024 * 1024

  def bounded_read(path, limit)
    # Only private, ordinary, non-symlink artifacts are accepted.
    stat = File.lstat(path)
    raise ArgumentError unless stat.file? && stat.size <= limit
    File.open(path, File::RDONLY | File::NOFOLLOW) do |file|
      raise ArgumentError unless file.stat.file?
      raw = file.read(limit + 1)
      raise ArgumentError unless raw && raw.bytesize <= limit
      raw
    end
  end

  def stage(directory, spec, as_of)
    name = spec.fetch(:name)
    raise ArgumentError, 'invalid stage name' unless name.match?(/\A[a-z][a-z0-9-]*\z/)
    report_path = File.join(directory, "#{name}.json")
    exit_path = File.join(directory, "#{name}.exit")
    native_exit = nil
    report = nil
    digest = nil
    exit_valid = false
    report_state = 'missing_report'
    begin
      raw_exit = bounded_read(exit_path, 32)
      raise ArgumentError unless raw_exit.match?(/\A[0-9]{1,3}\n?\z/)
      native_exit = Integer(raw_exit, 10)
      exit_valid = native_exit.between?(0, 255)
      native_exit = nil unless exit_valid
    rescue ArgumentError, SystemCallError
      native_exit = nil
    end

    # Independently retain a structurally valid report when the process
    # metadata is missing or corrupt. The run still fails closed.
    begin
      if File.exist?(report_path) || File.symlink?(report_path)
        raw = bounded_read(report_path, MAX_REPORT_BYTES)
        digest = Digest::SHA256.hexdigest(raw)
        report = AuditStrictJSON.parse(raw)
        report_state = 'reported'
      end
    rescue JSON::ParserError, ArgumentError, SystemCallError
      report_state = 'invalid_stage_artifact'
      report = nil
    end
    state = if report_state != 'reported'
              report_state
            elsif !exit_valid
              'invalid_exit_artifact'
            elsif ![0, 100, 101].include?(native_exit)
              'process_error'
            else
              'reported'
            end

    findings = AuditSummary.normalize(report: report, expected: spec.fetch(:inventory),
      native_exit: native_exit, as_of: as_of, aliases: spec.fetch(:aliases, []))
    if state != 'reported'
      findings << AuditSummary.finding({ id: "#{name}-execution", profile: 'audit',
        layer: 'execution', required: true }, 'ERROR', state)
    end
    if spec.key?(:harness_exit) && spec[:harness_exit] != 0
      findings << AuditSummary.finding({ id: "#{name}-harness", profile: 'audit',
        layer: 'execution', required: true }, 'ERROR', 'fixture_harness_failed')
    end
    findings.each do |f|
      f[:severity] = spec.fetch(:inventory).find { |i| i[:id] == f[:id] && i[:profile] == f[:profile] }&.fetch(:severity, 'high') || 'high'
      f[:report_ref] = "#{name}.json" if digest
    end
    [{ name: name, native_exit: native_exit, state: state,
       report_ref: digest ? "#{name}.json" : nil, report_sha256: digest,
       harness_exit: spec[:harness_exit] }, findings]
  end

  def finalize(directory:, run:, stages:)
    raise ArgumentError, 'no stages' if stages.empty?
    names = stages.map { |s| s.fetch(:name) }
    raise ArgumentError, 'duplicate stages' unless names.uniq == names
    keys = stages.flat_map { |s| s.fetch(:inventory).map { |i| [i.fetch(:profile), i.fetch(:id)] } }
    raise ArgumentError, 'duplicate expected controls' unless keys.uniq == keys
    as_of = Date.iso8601(run.fetch(:as_of))
    reports = stages.map { |s| stage(directory, s, as_of) }
    summary = AuditSummary.aggregate(reports.flat_map(&:last), scope: run.fetch(:scope))
    summary[:schema_version] = 1
    summary[:run] = run.merge(finished_at: Time.now.utc.iso8601, stages: reports.map(&:first),
      expected_controls: keys.map { |profile, id| { profile: profile, id: id } })
    summary[:full_compliance] = run[:mode] == 'live' && run.fetch(:scope) == 'full' &&
      summary[:complete] && summary[:exit_code].zero?
    summary
  end

  # Exclusive creation + rename in a fresh private run directory. A failed
  # finalization must not overwrite or report an earlier summary as current.
  def write(directory, summary)
    path = File.join(directory, 'summary.json')
    tmp = File.join(directory, '.summary.tmp')
    raise ArgumentError, 'summary already exists' if File.exist?(path) || File.symlink?(path)
    created = false
    File.open(tmp, File::WRONLY | File::CREAT | File::EXCL, 0o600) do |f|
      created = true
      f.write(JSON.pretty_generate(summary) + "\n")
      f.flush
      f.fsync
    end
    # Publish atomically without replacing an existing summary.
    File.link(tmp, path)
  ensure
    File.unlink(tmp) if created && File.file?(tmp) && !File.symlink?(tmp)
  end
end
