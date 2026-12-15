# frozen_string_literal: true
require_relative 'lab_cleanup_executor'

# Exercise the complete orchestration sequence against a loopback simulator.
# This fixture protocol is NOT the Hetzner create API. No live mode exists.
module LabFixtureLifecycle
  module_function
  CREATE_ORDER = %w[network firewall server].freeze
  CIDRS = {'hardened' => '10.91.1.0/24', 'noncompliant' => '10.91.2.0/24'}.freeze
  class Failed < StandardError; end

  def inventory(request, port)
    token = LabCleanupExecutor::FIXTURE_TOKEN
    result = HetznerInventory.read(project_id: request['project_id'], token: token,
      trusted_binding: {'project_id' => request['project_id'], 'token_sha256' => Digest::SHA256.hexdigest(token)},
      fixture_port: port)
    raise Failed, 'inventory_unavailable' unless result[:status] == 'ok'
    result.fetch(:inventory)
  end

  def spec(request, type, variant, ids)
    labels = {'owner' => C1Lease::OWNER, 'run_id' => request['run_id'],
      'created_at' => LabPreflight.timestamp(request['created_at']).strftime('%Y%m%dt%H%M%Sz'),
      'expires_at' => LabPreflight.timestamp(request['expires_at']).strftime('%Y%m%dt%H%M%Sz')}
    labels['variant'] = variant if type == 'server'
    base = {'type' => type, 'name' => "vps-lab-#{request['run_id']}-#{variant}", 'labels' => labels}
    case type
    when 'network'
      base.merge('cidr' => CIDRS.fetch(variant), 'subnet' => CIDRS.fetch(variant))
    when 'firewall'
      base.merge('rules' => [])
    when 'server'
      base.merge('network_id' => ids.fetch(['network', variant]), 'firewall_id' => ids.fetch(['firewall', variant]),
        'image_id' => request['image_id'], 'location' => request['location'], 'server_type' => request['server_type'],
        'public_ipv4' => false, 'public_ipv6' => false, 'backups' => false)
    end
  end

  def fixture_create(spec, port)
    raise Failed, 'invalid_fixture_port' unless port.is_a?(Integer) && port.between?(1, 65535)
    http = Net::HTTP.new('127.0.0.1', port, nil)
    http.open_timeout = http.read_timeout = http.write_timeout = 2
    http.max_retries = 0
    req = Net::HTTP::Post.new('/fixture/create', {'Authorization' => "Bearer #{LabCleanupExecutor::FIXTURE_TOKEN}",
      'Content-Type' => 'application/json'})
    req.body = JSON.generate(spec)
    raw = +''
    Timeout.timeout(5) do
      http.start do |connection|
        connection.request(req) do |response|
          raise Failed, 'create_unconfirmed' unless response.code == '201'
          response.read_body do |chunk|
            raise Failed, 'create_unconfirmed' if raw.bytesize + chunk.bytesize > 65_536
            raw << chunk
          end
        end
      end
    end
    row = AuditStrictJSON.parse(raw)
    raise Failed, 'create_unconfirmed' unless row.is_a?(Hash) && row.keys.sort == %w[id name type] &&
      row.slice('type', 'name') == spec.slice('type', 'name') && LabPreflight.positive_id?(row['id'])
    row.fetch('id')
  rescue Timeout::Error, IOError, SystemCallError, SocketError, Net::ProtocolError, JSON::ParserError
    raise Failed, 'create_unconfirmed'
  end

  def verify_inventory!(request, ledger, port)
    observed = inventory(request, port)
    expected = ledger.snapshot.fetch('resources')
    plan = LabPreflight.cleanup_plan(request: request, ledger: expected, inventory: observed,
      now: Time.now.utc, expired_only: false)
    # A dedicated empty project is required for this fixture protocol.
    unless %w[cleanup_plan_only zero_owned_resources].include?(plan[:status]) &&
      plan[:actions].size == expected.size && observed['resources'].size == expected.size
      raise Failed, 'inventory_mismatch'
    end
  end

  def run(request:, approval:, directory:, fixture_port:, audit:)
    result = {mode: 'fixture', full_compliance: false, status: 'blocked', cleanup: 'not_started'}
    return result unless fixture_port.is_a?(Integer) && fixture_port.between?(1, 65535) && audit.respond_to?(:call)
    gate = LabPreflight.preflight(request: request, approval: approval, now: Time.now.utc)
    return result.merge(status: gate) unless gate == 'private_plan_only'
    return result.merge(status: 'project_not_empty') unless inventory(request, fixture_port)['resources'].empty?
    ledger = ResourceLedger.new(directory, request)
    ledger.create!
    started = true
    ids = {}
    CREATE_ORDER.each do |type|
      CIDRS.each_key do |variant|
        # Revalidate the quote and authorization before every creation.
        gate = LabPreflight.preflight(request: request, approval: approval, now: Time.now.utc)
        raise Failed, gate unless gate == 'private_plan_only'
        verify_inventory!(request, ledger, fixture_port)
        body = spec(request, type, variant, ids)
        ledger.begin_create!(type, body.fetch('name'))
        id = fixture_create(body, fixture_port)
        ledger.confirm_created!(type, body.fetch('name'), id)
        ids[[type, variant]] = id
        verify_inventory!(request, ledger, fixture_port)
      end
    end
    ledger.seal!
    # The audit callback is a synthetic outcome check, never live evidence.
    expected = {'hardened' => 0, 'noncompliant' => 2}
    expected.each do |variant, exit_code|
      raise Failed, 'lease_expired' unless Time.now.utc < LabPreflight.timestamp(request['expires_at'])
      verify_inventory!(request, ledger, fixture_port)
      actual = audit.call(variant, ids.fetch(['server', variant]))
      raise Failed, 'audit_mismatch' unless actual.eql?(exit_code)
    end
    result[:status] = 'fixture_audit_passed'
    result
  rescue Failed => e
    result[:status] = e.message
    result
  rescue ResourceLedger::Invalid, SystemCallError, IOError
    result[:status] = 'ledger_unavailable'
    result
  rescue StandardError
    result[:status] = 'fixture_execution_error'
    result
  ensure
    if started
      begin
        if ledger.snapshot['pending']
          result[:cleanup] = 'unresolved_intent'
        else
          ledger.seal!
          cleanup = LabCleanupExecutor.cleanup(ledger: ledger, fixture_port: fixture_port, expired_only: false)
          result[:cleanup] = cleanup[:status]
        end
      rescue StandardError
        result[:cleanup] = 'cleanup_error'
      end
      result[:status] = 'fixture_passed' if result[:status] == 'fixture_audit_passed' && result[:cleanup] == 'zero_owned_resources'
      result[:status] = 'cleanup_incomplete' if result[:status] == 'fixture_audit_passed'
    end
  end
end
