# frozen_string_literal: true
require 'securerandom'
require 'tempfile'
require_relative 'production_host_transport'

# Internal execution boundary for a trusted, locally prepared candidate.
# Does not authorize a live target or issue a production binding receipt.
module ProductionHostExecution
  module_function
  LABEL = 'org.baselinectl.execution'
  ID = /\A[0-9a-f]{64}\z/
  ADMIN_TIMEOUT = 15

  def invoke(argv, timeout:, output: File::NULL)
    pid = Process.spawn(*argv, in: File::NULL, out: output, err: output, pgroup: true)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    loop do
      result = Process.waitpid2(pid, Process::WNOHANG)
      if result
        pid = nil
        return result.last.exitstatus
      end
      return nil if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
      sleep 0.02
    end
  ensure
    if pid
      # Kill the client process group, then reap it. Docker container cleanup
      # is separate because killing the client alone is insufficient.
      begin
        Process.kill('KILL', -pid)
      rescue Errno::ESRCH
        nil
      end
      begin
        Process.waitpid(pid)
      rescue Errno::ECHILD
        nil
      end
    end
  end

  def capture(argv, directory)
    Tempfile.create('docker-metadata', directory) do |file|
      code = invoke(argv, timeout: ADMIN_TIMEOUT, output: file)
      file.rewind
      # A successful empty listing is the expected proof of removal.
      # IO#read(length) returns nil at EOF, not an empty String.
      output = file.read(1025) || ''
      return nil unless code == 0 && output.bytesize <= 1024
      output.strip
    end
  end

  def inspect_owned(name, token, directory)
    format = '{{.Id}} {{index .Config.Labels "org.baselinectl.execution"}} {{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}'
    fields = capture(['docker', 'container', 'inspect', '--format', format, name], directory)&.split
    return nil unless fields&.size == 5 && ID.match?(fields[0]) && fields[1] == token
    fields
  end

  def cleanup(name, token, directory)
    owned = inspect_owned(name, token, directory)
    return false unless owned
    id = owned.first
    return false unless invoke(['docker', 'container', 'rm', '--force', id], timeout: ADMIN_TIMEOUT) == 0
    capture(['docker', 'container', 'ls', '--all', '--quiet', '--no-trunc', '--filter', "id=#{id}"], directory) == ''
  rescue StandardError
    false
  end

  def execute(candidate, timeout: 90, log: nil)
    raise ArgumentError unless timeout.is_a?(Integer) && timeout.between?(1, 300)
    argv = candidate.fetch(:argv)
    directory = ProductionHostTransport.private_path(candidate.fetch(:directory), directory: true)
    raise ArgumentError unless argv.first(3) == %w[docker run --rm]
    token = SecureRandom.hex(16)
    name = "baselinectl-audit-#{token}"
    result = { native_exit: nil, state: 'execution_error', cleanup_confirmed: false }
    begin
      created = invoke(['docker', 'create', '--name', name, '--label', "#{LABEL}=#{token}", *argv.drop(3)], timeout: ADMIN_TIMEOUT)
      if created == 0 && (owned = inspect_owned(name, token, directory)) && owned[2] == 'created'
        id = owned.first
        # Native output is suppressed by default; only synthetic fixture tests
        # opt in to a private diagnostic file.
        status = if log
                   File.open(log, File::WRONLY | File::CREAT | File::EXCL, 0o600) do |f|
                     invoke(['docker', 'start', '--attach', id], timeout: timeout, output: f)
                   end
                 else
                   invoke(['docker', 'start', '--attach', id], timeout: timeout)
                 end
        final = inspect_owned(name, token, directory)
        if status.nil?
          result[:state] = 'timeout_or_signal'
        elsif final && final[0] == id && final[2] == 'exited' && final[3].match?(/\A[0-9]{1,3}\z/) && final[4] == 'false' && status == final[3].to_i
          result[:native_exit] = status
          result[:state] = 'exited'
        end
      end
    rescue StandardError
      # Never surface arbitrary Docker output or exception messages.
      result[:state] = 'execution_error'
    ensure
      result[:cleanup_confirmed] = cleanup(name, token, directory)
      unless result[:cleanup_confirmed]
        result[:native_exit] = nil
        result[:state] = 'cleanup_unconfirmed'
      end
    end
    result
  end
end
