# frozen_string_literal: true
require_relative 'lab_cleanup_executor'

# Independent one-shot expiry recovery, restricted to the loopback fixture.
# The trusted request is supplied separately from the resource journal.
module LabTTLJanitor
  module_function

  def run(directory:, fixture_port:)
    return {status: 'blocked', deleted: []} unless fixture_port.is_a?(Integer) && fixture_port.between?(1, 65535)
    directory = File.expand_path(directory)
    stat = File.lstat(directory)
    raise ResourceLedger::Invalid unless stat.directory? && stat.uid == Process.uid && (stat.mode & 0o777) == 0o700
    request = File.open(File.join(directory, 'request.json'), File::RDONLY | File::NOFOLLOW) do |file|
      info = file.stat
      raise ResourceLedger::Invalid unless info.file? && info.uid == Process.uid &&
        (info.mode & 0o777) == 0o600 && info.size <= ResourceLedger::MAX_BYTES
      raw = file.read(ResourceLedger::MAX_BYTES + 1)
      raise ResourceLedger::Invalid unless raw && raw.bytesize <= ResourceLedger::MAX_BYTES
      AuditStrictJSON.parse(raw)
    end
    ledger = ResourceLedger.new(directory, request)
    state = ledger.expire!
    return {status: state, deleted: []} unless state == 'sealed'
    LabCleanupExecutor.cleanup(ledger: ledger, fixture_port: fixture_port, expired_only: true, nonblock: true)
  rescue ResourceLedger::Busy
    {status: 'busy', deleted: []}
  rescue ResourceLedger::Invalid, SystemCallError, IOError, JSON::ParserError, ArgumentError, TypeError
    {status: 'blocked', deleted: []}
  end

  def cli(args)
    unless args.size == 3 && args.first == '--fixture' && args.last.match?(/\A[0-9]{1,5}\z/)
      puts JSON.generate(status: 'blocked', deleted: [])
      return 1
    end
    result = run(directory: args[1], fixture_port: Integer(args[2], 10))
    puts JSON.generate(result)
    case result[:status]
    when 'zero_owned_resources', 'not_expired' then 0
    when 'busy' then 3
    else 1
    end
  end
end

exit LabTTLJanitor.cli(ARGV) if $PROGRAM_NAME == __FILE__
