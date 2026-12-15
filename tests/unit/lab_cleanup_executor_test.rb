# frozen_string_literal: true
require 'minitest/autorun'
require 'tmpdir'
require 'socket'
require 'uri'
require 'open3'
require 'rbconfig'
require_relative '../../scripts/lab_cleanup_executor'

class LabCleanupExecutorTest < Minitest::Test
  def setup
    @directory = Dir.mktmpdir
    @now = Time.now.utc
    @start = (@now - 3600).iso8601
    @finish = (@now - 1).iso8601
    @request = {'run_id' => 'fixture-run', 'project_id' => 42, 'image_id' => 200,
      'server_type' => 'cx23', 'location' => 'hel1', 'counts' => {'server' => 2, 'network' => 2, 'subnet' => 2, 'firewall' => 2},
      'created_at' => @start, 'expires_at' => @finish, 'quote_expires_at' => @finish,
      'estimated_cost_eur_micros' => 100_000, 'public_ipv4' => false, 'public_ipv6' => false, 'external_probe' => false, 'backups' => false}
    @ledger = ResourceLedger.new(@directory, @request)
    @ledger.create!
    @rows = []
    @deletes = []
    @mode = :normal
    @server = TCPServer.new('127.0.0.1', 0)
    @thread = Thread.new do
      loop do
        connection = @server.accept
        begin
          method, path = connection.gets.split
          headers = {}
          while (line = connection.gets) && line != "\r\n"
            key, value = line.split(':', 2)
            headers[key.downcase] = value.strip
          end
          status, body = response(method, path, headers)
          connection.write("HTTP/1.1 #{status} Fixture\r\nContent-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n")
          connection.write(body)
        rescue IOError, SystemCallError
          nil
        ensure
          connection.close
        end
      end
    rescue IOError, Errno::EBADF
      nil
    end
  end

  def teardown
    @server.close
    @thread.join(2)
    @thread.kill if @thread.alive?
    FileUtils.remove_entry(@directory)
  end

  def add(type, id, variant = 'hardened')
    name = "vps-lab-fixture-run-#{variant}"
    @ledger.begin_create!(type, name)
    @rows << {'type' => type, 'id' => id, 'name' => name, 'labels' => {
      'owner' => C1Lease::OWNER, 'run_id' => @request['run_id'],
      'created_at' => Time.iso8601(@start).strftime('%Y%m%dt%H%M%Sz'),
      'expires_at' => Time.iso8601(@finish).strftime('%Y%m%dt%H%M%Sz')}}
    @ledger.confirm_created!(type, name, id)
  end

  def response(method, path, headers)
    return [403, '{}'] unless headers['authorization'] == "Bearer #{LabCleanupExecutor::FIXTURE_TOKEN}"
    uri = URI(path)
    _, _, plural, id = uri.path.split('/')
    type = plural.delete_suffix('s')
    if method == 'GET'
      return [429, '{}'] if @mode == :unavailable || (@mode == :after_delete_unavailable && @deletes.any?)
      rows = @rows.select { |r| r['type'] == type }
      return [200, JSON.generate(plural => rows, 'meta' => {'pagination' => {
        'page' => 1, 'per_page' => 50, 'previous_page' => nil, 'next_page' => nil, 'last_page' => 1, 'total_entries' => rows.size}})]
    end
    return [400, '{}'] unless method == 'DELETE' && id
    @deletes << [type, Integer(id)]
    return [503, '{}'] if @mode == :delete_failure
    return [202, '{}'] if @mode == :not_removed
    @rows.reject! { |r| r['type'] == type && r['id'] == Integer(id) }
    [204, '']
  end

  def cleanup(expired_only: true)
    # New object models a separate cleanup process opening durable state.
    reopened = ResourceLedger.new(@directory, @request)
    LabCleanupExecutor.cleanup(ledger: reopened, fixture_port: @server.addr[1], expired_only: expired_only)
  end

  def test_persisted_intent_blocks_cleanup_until_resolved_and_sealed
    @ledger.begin_create!('server', 'vps-lab-fixture-run-hardened')
    assert_raises(ResourceLedger::Invalid) { @ledger.seal! }
    assert_equal 'blocked', cleanup[:status]
    assert_empty @deletes
    reopened = ResourceLedger.new(@directory, @request)
    assert_equal 'server', reopened.snapshot['pending']['type']
  end

  def test_exact_id_cleanup_and_independent_zero_confirmation
    add('network', 30)
    add('firewall', 20)
    add('server', 10)
    @ledger.seal!
    @rows << {'type' => 'server', 'id' => 999, 'name' => 'unrelated', 'labels' => {}}
    result = cleanup
    assert_equal 'zero_owned_resources', result[:status]
    assert_equal [['server', 10], ['firewall', 20], ['network', 30]], @deletes
    assert_equal 3, result[:deleted].size
    assert_equal [999], @rows.map { |r| r['id'] }
    assert_equal 'zero_owned_resources', cleanup[:status]
    assert_equal 3, @deletes.size
  end

  def test_unknown_created_resource_blocks_all_deletes
    add('server', 10)
    @rows << @rows.first.merge('id' => 11)
    @ledger.seal!
    assert_equal 'blocked', cleanup[:status]
    assert_empty @deletes
  end

  def test_unconfirmed_delete_does_not_continue
    add('server', 10)
    add('network', 30)
    @ledger.seal!
    @mode = :not_removed
    result = cleanup
    assert_equal 'deletion_unconfirmed', result[:status]
    assert_empty result[:deleted]
    assert_equal [['server', 10]], @deletes
  end

  def test_lost_inventory_after_delete_does_not_claim_success
    add('server', 10)
    add('network', 30)
    @ledger.seal!
    @mode = :after_delete_unavailable
    result = cleanup
    assert_equal 'inventory_unavailable', result[:status]
    assert_empty result[:deleted]
    assert_equal [['server', 10]], @deletes
    @mode = :normal
    assert_equal 'zero_owned_resources', cleanup[:status]
    assert_equal [['server', 10], ['network', 30]], @deletes
  end

  def test_delete_failure_stops_without_retry
    add('server', 10)
    @ledger.seal!
    @mode = :delete_failure
    assert_equal 'delete_unavailable', cleanup[:status]
    assert_equal [['server', 10]], @deletes
  end

  def test_expiry_only_does_not_delete_before_expiry
    add('server', 10)
    @ledger.seal!
    result = LabCleanupExecutor.cleanup(ledger: @ledger, fixture_port: @server.addr[1], expired_only: true,
      clock: -> { Time.iso8601(@finish) - 1 })
    # Inventory time is now later than the injected clock, so the fresh
    # inventory gate blocks before expiry evaluation.
    assert_includes %w[blocked not_expired], result[:status]
    assert_empty @deletes
  end

  def test_corrupt_ledger_and_symlink_are_rejected
    path = File.join(@directory, 'ledger.json')
    File.write(path, '{"version":1,"version":1}')
    assert_equal 'blocked', cleanup[:status]
    File.unlink(path)
    File.symlink('/dev/null', path)
    assert_equal 'blocked', cleanup[:status]
    assert_empty @deletes
  end

  def test_sealed_ledger_rejects_new_create
    @ledger.seal!
    assert_raises(ResourceLedger::Invalid) { @ledger.begin_create!('server', 'vps-lab-fixture-run-hardened') }
    assert_equal 'zero_owned_resources', cleanup[:status]
  end

  def test_duplicate_creation_and_wrong_confirmation_rejected
    name = 'vps-lab-fixture-run-hardened'
    add('server', 10)
    assert_raises(ResourceLedger::Invalid) { @ledger.begin_create!('server', name) }
    @ledger.begin_create!('server', 'vps-lab-fixture-run-noncompliant')
    assert_raises(ResourceLedger::Invalid) { @ledger.confirm_created!('server', name, 11) }
    assert_raises(ResourceLedger::Invalid) { @ledger.confirm_created!('server', 'vps-lab-fixture-run-noncompliant', 10) }
    assert_equal 'server', @ledger.snapshot['pending']['type']
  end

  def test_wrong_request_cannot_reopen_ledger
    @request['project_id'] = 43
    assert_equal 'blocked', cleanup[:status]
    assert_empty @deletes
  end
  def write_request
    File.open(File.join(@directory, 'request.json'), File::WRONLY | File::CREAT | File::TRUNC, 0o600) do |file|
      file.write(JSON.generate(@request))
    end
  end

  def janitor
    script = File.expand_path('../../scripts/lab_ttl_janitor.rb', __dir__)
    out, err, status = Open3.capture3(RbConfig.ruby, script, '--fixture', @directory, @server.addr[1].to_s)
    assert_empty err
    [JSON.parse(out), status.exitstatus]
  end

  def kill_producer_after_intent(confirm:)
    write_request
    script = File.expand_path('../../scripts/resource_ledger.rb', __dir__)
    code = <<~'RUBY'
      require ARGV[0]
      request = JSON.parse(File.read(File.join(ARGV[1], 'request.json')))
      ledger = ResourceLedger.new(ARGV[1], request)
      name = 'vps-lab-fixture-run-hardened'
      ledger.begin_create!('server', name)
      ledger.confirm_created!('server', name, 10) if ARGV[2] == 'true'
      Process.kill('KILL', Process.pid)
    RUBY
    # The parent owns the simulator; only the separate producer dies.
    @rows << {'type' => 'server', 'id' => 10, 'name' => 'vps-lab-fixture-run-hardened', 'labels' => {
      'owner' => C1Lease::OWNER, 'run_id' => @request['run_id'],
      'created_at' => Time.iso8601(@start).strftime('%Y%m%dt%H%M%Sz'),
      'expires_at' => Time.iso8601(@finish).strftime('%Y%m%dt%H%M%Sz')}}
    out, err, status = Open3.capture3(RbConfig.ruby, '-e', code, script, @directory, confirm.to_s)
    assert_empty out
    assert_empty err
    assert status.signaled?
    assert_equal Signal.list.fetch('KILL'), status.termsig
  end

  def test_independent_janitor_recovers_after_producer_sigkill
    kill_producer_after_intent(confirm: true)
    result, code = janitor
    assert_equal 0, code
    assert_equal 'zero_owned_resources', result['status']
    assert_equal [['server', 10]], @deletes
    assert_empty @rows
    assert_equal 'sealed', @ledger.snapshot['state']
    assert_raises(ResourceLedger::Invalid) { @ledger.begin_create!('network', 'vps-lab-fixture-run-hardened') }
    assert_equal 'zero_owned_resources', janitor.first['status']
    assert_equal 1, @deletes.size
  end

  def test_independent_janitor_refuses_uncertain_creation_after_sigkill
    kill_producer_after_intent(confirm: false)
    result, code = janitor
    assert_equal 1, code
    assert_equal 'unresolved_intent', result['status']
    assert_empty @deletes
    assert_equal 1, @rows.size
  end

  def test_independent_janitor_respects_lock
    add('server', 10)
    write_request
    @ledger.synchronize do
      result, code = janitor
      assert_equal 3, code
      assert_equal 'busy', result['status']
      assert_empty @deletes
    end
    assert_equal 'zero_owned_resources', janitor.first['status']
  end

  def test_independent_janitor_refuses_wrong_request_and_symlink
    add('server', 10)
    @request['project_id'] = 43
    write_request
    assert_equal 'blocked', janitor.first['status']
    path = File.join(@directory, 'request.json')
    File.unlink(path)
    File.symlink('/dev/null', path)
    assert_equal 'blocked', janitor.first['status']
    assert_empty @deletes
  end

  def test_expire_does_not_fence_unexpired_ledger
    add('server', 10)
    assert_equal 'not_expired', @ledger.expire!(now: Time.iso8601(@finish) - 1)
    assert_equal 'open', @ledger.snapshot['state']
    assert_empty @deletes
  end
end
