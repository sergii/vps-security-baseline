# frozen_string_literal: true
require_relative 'resource_ledger'
require_relative 'hetzner_inventory'

# This executor is intentionally restricted to the loopback fixture transport.
# No live DELETE endpoint or production CLI exists. The same durable ledger
# is reopened by an independent process for expiry-only recovery.
module LabCleanupExecutor
  module_function
  FIXTURE_TOKEN = 'f' * 64
  MAX_STEPS = 6

  def cleanup(ledger:, fixture_port:, expired_only:, nonblock: false, clock: -> { Time.now.utc })
    return {status: 'blocked', deleted: []} unless fixture_port.is_a?(Integer) && fixture_port.between?(1, 65535) &&
      [true, false].include?(expired_only)
    deleted = []
    ledger.with_sealed(nonblock: nonblock) do |state|
      request = state.fetch('request')
      binding = {'project_id' => request.fetch('project_id'), 'token_sha256' => Digest::SHA256.hexdigest(FIXTURE_TOKEN)}
      previous = nil
      (MAX_STEPS + 1).times do
        result = HetznerInventory.read(project_id: request['project_id'], token: FIXTURE_TOKEN,
          trusted_binding: binding, fixture_port: fixture_port)
        return {status: 'inventory_unavailable', deleted: deleted} unless result[:status] == 'ok'
        plan = LabPreflight.cleanup_plan(request: request, ledger: state.fetch('resources'),
          inventory: result.fetch(:inventory), now: clock.call, expired_only: expired_only)
        return {status: plan[:status], deleted: deleted} unless %w[cleanup_plan_only zero_owned_resources].include?(plan[:status])
        # A DELETE response is not proof of disappearance. Do not issue
        # another deletion until a fresh complete inventory confirms it.
        if previous
          return {status: 'deletion_unconfirmed', deleted: deleted} if plan[:actions].include?(previous)
          deleted << previous
        end
        return {status: 'zero_owned_resources', deleted: deleted} if plan[:status] == 'zero_owned_resources'
        return {status: 'blocked', deleted: deleted} if deleted.size >= MAX_STEPS
        action = plan[:actions].first
        return {status: 'delete_unavailable', deleted: deleted} unless fixture_delete(action, fixture_port)
        previous = action
      end
      {status: 'blocked', deleted: deleted}
    end
  rescue ResourceLedger::Busy
    {status: 'busy', deleted: deleted || []}
  rescue ResourceLedger::Invalid
    {status: 'blocked', deleted: deleted || []}
  end

  def fixture_delete(action, port)
    return false unless LabPreflight::TYPES.include?(action['type']) && LabPreflight.positive_id?(action['id']) &&
      port.is_a?(Integer) && port.between?(1, 65535)
    http = Net::HTTP.new('127.0.0.1', port, nil)
    http.open_timeout = http.read_timeout = http.write_timeout = 2
    http.max_retries = 0
    request = Net::HTTP::Delete.new("/v1/#{action['type']}s/#{action['id']}", {'Authorization' => "Bearer #{FIXTURE_TOKEN}"})
    Timeout.timeout(5) do
      http.start do |connection|
        connection.request(request) do |response|
          # No redirect or automatic retry. Even 404 must be verified by list.
          return %w[200 202 204 404].include?(response.code)
        end
      end
    end
  rescue Timeout::Error, SystemCallError, IOError, Net::ProtocolError, SocketError
    false
  end
end
