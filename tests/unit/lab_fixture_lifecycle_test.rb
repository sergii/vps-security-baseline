# frozen_string_literal: true
require 'minitest/autorun'
require 'tmpdir'
require 'socket'
require 'uri'
require_relative '../../scripts/lab_fixture_lifecycle'

class LabFixtureLifecycleTest < Minitest::Test
  def setup
    @directory = Dir.mktmpdir
    now = Time.now.utc
    @request = {'run_id' => 'fixture-life', 'project_id' => 42, 'image_id' => 200,
      'server_type' => 'cx23', 'location' => 'hel1', 'counts' => {'server' => 2, 'network' => 2, 'subnet' => 2, 'firewall' => 2},
      'created_at' => (now - 1).iso8601, 'expires_at' => (now + 600).iso8601,
      'quote_expires_at' => (now + 300).iso8601, 'estimated_cost_eur_micros' => 100_000,
      'public_ipv4' => false, 'public_ipv6' => false, 'external_probe' => false, 'backups' => false}
    @approval = {'request' => Marshal.load(Marshal.dump(@request)), 'approved_at' => now.iso8601,
      'maximum_cost_eur_micros' => 200_000}
    @rows, @posts, @deletes, @audits = [], [], [], []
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
          body = connection.read(Integer(headers.fetch('content-length', '0')))
          status, response = respond(method, path, headers, body)
          next unless status
          connection.write("HTTP/1.1 #{status} Fixture\r\nContent-Length: #{response.bytesize}\r\nConnection: close\r\n\r\n")
          connection.write(response)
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

  def respond(method, path, headers, body)
    return [403, '{}'] unless headers['authorization'] == "Bearer #{LabCleanupExecutor::FIXTURE_TOKEN}"
    if method == 'POST' && path == '/fixture/create'
      spec = JSON.parse(body)
      @posts << spec
      # Inspect the real durable file, before acknowledging the create.
      pending = JSON.parse(File.read(File.join(@directory, 'ledger.json')))['pending']
      raise 'intent not durable' unless pending == spec.slice('type', 'name')
      id = 100 + @posts.size
      row = spec.slice('type', 'name', 'labels').merge('id' => id)
      @rows << row
      return [nil, ''] if @mode == :lost_response && @posts.size == 2
      return [201, JSON.generate(row.slice('type', 'name', 'id').merge('id' => 'invalid'))] if @mode == :invalid_id
      return [201, JSON.generate(row.slice('type', 'name', 'id'))]
    end
    _, _, plural, id = URI(path).path.split('/')
    type = plural.delete_suffix('s')
    if method == 'GET'
      return [429, '{}'] if @mode == :inventory_outage || (@mode == :outage_after_create && @posts.any?)
      rows = @rows.select { |r| r['type'] == type }
      return [200, JSON.generate(plural => rows, 'meta' => {'pagination' => {'page' => 1, 'per_page' => 50,
        'previous_page' => nil, 'next_page' => nil, 'last_page' => 1, 'total_entries' => rows.size}})]
    end
    return [400, '{}'] unless method == 'DELETE' && id
    @deletes << [type, Integer(id)]
    return [503, '{}'] if @mode == :delete_failure
    @rows.reject! { |row| row['type'] == type && row['id'] == Integer(id) }
    [204, '']
  end

  def execute(approval: @approval, &audit)
    audit ||= ->(variant, id) { @audits << [variant, id]; variant == 'hardened' ? 0 : 2 }
    LabFixtureLifecycle.run(request: @request, approval: approval, directory: @directory,
      fixture_port: @server.addr[1], audit: audit)
  end

  def test_complete_lifecycle_uses_exact_dependencies_and_cleanup_order
    result = execute
    assert_equal 'fixture_passed', result[:status]
    assert_equal 'fixture', result[:mode]
    refute result[:full_compliance]
    assert_equal 'zero_owned_resources', result[:cleanup]
    assert_equal %w[network network firewall firewall server server], @posts.map { |p| p['type'] }
    assert_equal [['10.91.1.0/24', '10.91.1.0/24'], ['10.91.2.0/24', '10.91.2.0/24']], @posts.take(2).map { |p| p.values_at('cidr', 'subnet') }
    assert_equal [[101, 103], [102, 104]], @posts.last(2).map { |p| p.values_at('network_id', 'firewall_id') }
    @posts.last(2).each do |p|
      assert_equal [false, false, false], p.values_at('public_ipv4', 'public_ipv6', 'backups')
    end
    assert_equal [['hardened', 105], ['noncompliant', 106]], @audits
    assert_equal [['server', 105], ['server', 106], ['firewall', 103], ['firewall', 104], ['network', 101], ['network', 102]], @deletes
    assert_empty @rows
  end

  def test_no_approval_no_requests
    assert_equal 'missing_approval', execute(approval: nil)[:status]
    assert_empty @posts
    assert_empty @deletes
    refute File.exist?(File.join(@directory, 'ledger.json'))
  end

  def test_budget_denial_no_creation
    @approval['maximum_cost_eur_micros'] = 1
    assert_equal 'budget_exceeded', execute[:status]
    assert_empty @posts
  end

  def test_nonempty_project_is_never_modified
    @rows << {'type' => 'server', 'id' => 999, 'name' => 'foreign', 'labels' => {}}
    assert_equal 'project_not_empty', execute[:status]
    assert_empty @posts
    assert_empty @deletes
  end

  def test_initial_inventory_outage_blocks
    @mode = :inventory_outage
    assert_equal 'inventory_unavailable', execute[:status]
    assert_empty @posts
  end

  def test_audit_failure_still_cleans_up
    result = execute { |_variant, _id| 1 }
    assert_equal 'audit_mismatch', result[:status]
    assert_equal 'zero_owned_resources', result[:cleanup]
    assert_equal 6, @deletes.size
    assert_empty @rows
  end

  def test_unexpected_audit_exception_still_cleans_up
    result = execute { raise 'synthetic audit failure' }
    assert_equal 'fixture_execution_error', result[:status]
    assert_equal 'zero_owned_resources', result[:cleanup]
    assert_equal 6, @deletes.size
  end

  def test_ambiguous_creation_never_claims_zero_resources
    @mode = :lost_response
    result = execute
    assert_equal 'create_unconfirmed', result[:status]
    assert_equal 'unresolved_intent', result[:cleanup]
    assert_equal 2, @posts.size
    assert_empty @deletes
    assert_equal 2, @rows.size
    state = ResourceLedger.new(@directory, @request).snapshot
    assert_equal 1, state['resources'].size
    assert_equal 'network', state['pending']['type']
  end

  def test_invalid_id_blocks_without_guessing
    @mode = :invalid_id
    result = execute
    assert_equal 'create_unconfirmed', result[:status]
    assert_equal 'unresolved_intent', result[:cleanup]
    assert_empty @deletes
  end

  def test_inventory_loss_after_creation_preserves_confirmed_id
    @mode = :outage_after_create
    result = execute
    assert_equal 'inventory_unavailable', result[:status]
    assert_equal 'inventory_unavailable', result[:cleanup]
    assert_empty @deletes
    assert_equal 1, ResourceLedger.new(@directory, @request).snapshot['resources'].size
  end

  def test_cleanup_failure_never_returns_pass
    @mode = :delete_failure
    result = execute
    assert_equal 'cleanup_incomplete', result[:status]
    assert_equal 'delete_unavailable', result[:cleanup]
    assert_equal 1, @deletes.size
    refute result[:full_compliance]
  end

  def test_existing_journal_is_not_overwritten_or_cleaned
    ResourceLedger.new(@directory, @request).create!
    assert_equal 'ledger_unavailable', execute[:status]
    assert_empty @posts
    assert_empty @deletes
  end
end
