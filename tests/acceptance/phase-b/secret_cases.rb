# frozen_string_literal: true
require 'json'
require 'fileutils'
require_relative '../../../collectors/fixture_projection'
require_relative 'evidence_cases'

module SecretCases
  module_function

  def generate(dir)
    # An invented canary, not a credential. Only the temporary fixture
    # workspace contains the marker; no real API request is made.
    marker = 'fixture-secret-' + File.basename(dir) + '-c4d82ef3'
    File.write(File.join(dir, 'canary.txt'), marker, mode: 'w', perm: 0o600)
    %w[healthy exposed malformed].each do |name|
      context = EvidenceCases.context
      raw = {
        'target_identity' => context.fetch('target_identity').merge('private_key' => marker),
        'status' => 'ok', 'scope' => context.fetch('scope').merge('complete' => true, 'token' => marker),
        'listener_exposed' => name == 'exposed', 'token' => marker,
        'environment' => { 'PASSWORD' => marker }, 'error_message' => marker
      }
      raw['target_identity']['ssh_host_key_fingerprint'] = marker if name == 'malformed'
      projected = FixtureProjection.project(raw, context)
      fixture = File.join(dir, name)
      FileUtils.mkdir_p(fixture, mode: 0o700)
      File.write(File.join(fixture, 'context.json'), JSON.generate(context))
      File.write(File.join(fixture, 'evidence.json'), JSON.generate(projected))
    end
  end

  def verify(dir)
    { 'healthy' => 0, 'exposed' => 2, 'malformed' => 1 }.each do |name, code|
      report = JSON.parse(File.read(File.join(dir, "#{name}.json")))
      native = Integer(File.read(File.join(dir, "#{name}.exit")))
      findings = AuditSummary.normalize(report: report, expected: EvidenceCases.inventory, native_exit: native, as_of: Date.today)
      summary = AuditSummary.aggregate(findings, scope: 'synthetic-full')
      raise 'Unexpected canary scenario outcome' unless summary[:exit_code] == code
      File.write(File.join(dir, "#{name}.summary.json"), JSON.pretty_generate(summary))
      puts "PASS projection and policy #{name}: canonical exit #{code}"
    end
  end

  def scan(dir, marker_file)
    marker = File.binread(marker_file)
    abort 'Invalid canary' unless marker.bytesize >= 16
    files = Dir.glob(File.join(dir, '**', '*'), File::FNM_DOTMATCH).select { |p| File.file?(p) }
    abort 'No artifacts to inspect' if files.empty?
    # Do not print offending bytes or file names, which may themselves leak.
    abort 'Secret canary detected; publication blocked' if files.any? { |p| p.include?(marker) || File.binread(p).include?(marker) }
    puts "PASS canary absent from #{files.size} artifacts"
  end
end

if $PROGRAM_NAME == __FILE__
  mode, dir, marker = ARGV
  case mode
  when 'generate' then SecretCases.generate(dir)
  when 'verify' then SecretCases.verify(dir)
  when 'scan' then SecretCases.scan(dir, marker)
  else abort 'Unknown operation'
  end
end
