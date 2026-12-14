# frozen_string_literal: true

require 'digest'
require 'time'
require_relative 'summarize'

# Finalization of independent stages. The inventory and run descriptor come
# from trusted configuration, never from the reports under examination.
module AuditRun
  module_function

  def stage(directory, spec, as_of)
    name = spec.fetch(:name)
    raise ArgumentError, 'invalid stage name' unless name.match?(/\A[a-z][a-z0-9-]*\z/)
    report_path = File.join(directory, "#{name}.json")
    exit_path = File.join(directory, "#{name}.exit")
    native_exit = nil
    report = nil
    digest = nil
    state = 'missing_report'
    begin
      native_exit = Integer(File.read(exit_path).strip, 10)
      raise ArgumentError unless native_exit.between?(0, 255)
      if File.file?(report_path) && !File.symlink?(report_path)
        raw = File.binread(report_path)
        digest = Digest::SHA256.hexdigest(raw)
        report = JSON.parse(raw)
        state = [0, 100, 101].include?(native_exit) ? 'reported' : 'process_error'
      end
    rescue JSON::ParserError, ArgumentError, SystemCallError
      state = 'invalid_stage_artifact'
      report = nil
    end

    findings = AuditSummary.normalize(report: report, expected: spec.fetch(:inventory),
      native_exit: native_exit, as_of: as_of, aliases: spec.fetch(:aliases, []))
    if state != 'reported'
      findings << AuditSummary.finding({ id: "#{name}-execution", profile: 'audit',
        layer: 'execution', required: true }, 'ERROR', state)
    end
    findings.each do |f|
      f[:severity] = spec.fetch(:inventory).find { |i| i[:id] == f[:id] && i[:profile] == f[:profile] }&.fetch(:severity, 'high') || 'high'
      f[:report_ref] = "#{name}.json" if digest
    end
    [{ name: name, native_exit: native_exit, state: state,
       report_ref: digest ? "#{name}.json" : nil, report_sha256: digest }, findings]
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
    File.open(tmp, File::WRONLY | File::CREAT | File::EXCL, 0o600) do |f|
      f.write(JSON.pretty_generate(summary) + "\n")
      f.flush
      f.fsync
    end
    File.rename(tmp, path)
  rescue StandardError
    File.unlink(tmp) if tmp && File.file?(tmp) && !File.symlink?(tmp)
    raise
  end
end
