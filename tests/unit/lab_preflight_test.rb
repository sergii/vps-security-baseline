# frozen_string_literal: true
require 'minitest/autorun'
require_relative '../../scripts/lab_preflight'

class LabPreflightTest < Minitest::Test
  def setup
    @now = Time.utc(2026, 12, 15, 0, 0, 30)
    @request = {
      'run_id' => 'fixture-run', 'project_id' => 100, 'image_id' => 200,
      'server_type' => 'cx23', 'location' => 'hel1',
      'counts' => {'server' => 2, 'network' => 2, 'subnet' => 2, 'firewall' => 2},
      'created_at' => '2026-12-15T00:00:00Z', 'expires_at' => '2026-12-15T01:00:00Z',
      'quote_expires_at' => '2026-12-15T00:10:00Z', 'estimated_cost_eur_micros' => 100_000,
      'public_ipv4' => false, 'public_ipv6' => false, 'external_probe' => false, 'backups' => false
    }
    @approval = {'request' => Marshal.load(Marshal.dump(@request)), 'approved_at' => '2026-12-14T23:59:00Z',
      'maximum_cost_eur_micros' => 200_000}
    @ledger = LabPreflight::TYPES.each_with_index.flat_map do |type, i|
      LabPreflight::VARIANTS.each_with_index.map do |v, j|
        {'type' => type, 'id' => i * 10 + j + 1, 'name' => "vps-lab-fixture-run-#{v}"}
      end
    end
    @inventory = {'complete' => true, 'observed_at' => '2026-12-15T00:00:30Z', 'project_id' => 100,
      'resources' => @ledger.reverse.map { |r| r.merge('labels' => {
        'owner' => C1Lease::OWNER, 'run_id' => 'fixture-run', 'created_at' => '20261215t000000z',
        'expires_at' => '20261215t010000z'
      }) }}
  end

  def preflight
    LabPreflight.preflight(request: @request, approval: @approval, now: @now)
  end

  def cleanup(expired_only: false)
    LabPreflight.cleanup_plan(request: @request, ledger: @ledger, inventory: @inventory,
      now: @now, expired_only: expired_only)
  end

  def test_private_plan_only
    assert_equal 'private_plan_only', preflight
  end

  def test_missing_approval
    @approval = nil
    assert_equal 'missing_approval', preflight
  end

  def test_changed_image_rejected
    @request['image_id'] += 1
    assert_equal 'invalid_approval', preflight
  end

  def test_public_access_and_resource_expansion_rejected
    %w[public_ipv4 public_ipv6 external_probe backups].each do |field|
      @request[field] = true
      assert_equal 'invalid_request', preflight
      @request[field] = false
    end
    @request['counts']['server'] = 3
    assert_equal 'invalid_request', preflight
    @request['counts']['server'] = 2.0
    assert_equal 'invalid_request', preflight
  end

  def test_budget_exceeded
    @approval['maximum_cost_eur_micros'] = 99_999
    assert_equal 'budget_exceeded', preflight
  end

  def test_expired_approval
    @approval['approved_at'] = '2026-12-14T23:30:00Z'
    assert_equal 'invalid_approval_time', preflight
  end

  def test_expired_quote
    @request['quote_expires_at'] = @approval['request']['quote_expires_at'] = '2026-12-15T00:00:00Z'
    assert_equal 'expired_quote', preflight
  end

  def test_stale_or_future_lease
    @now += 90
    assert_equal 'invalid_lease_time', preflight
    @now -= 150
    assert_equal 'invalid_lease_time', preflight
  end

  def test_overlong_and_invalid_calendar_lease
    @request['expires_at'] = '2026-12-15T02:00:01Z'
    assert_equal 'invalid_request', preflight
    @request['expires_at'] = '2026-02-30T00:00:00Z'
    assert_equal 'invalid_request', preflight
  end

  def test_cleanup_exact_ids_and_dependency_order
    result = cleanup
    assert_equal 'cleanup_plan_only', result[:status]
    assert_equal @ledger, result[:actions]
  end

  def test_janitor_not_before_expiry
    assert_equal 'not_expired', cleanup(expired_only: true)[:status]
    @now = Time.utc(2026, 12, 15, 1)
    @inventory['observed_at'] = @now.iso8601
    assert_equal 'cleanup_plan_only', cleanup(expired_only: true)[:status]
  end

  def test_incomplete_or_stale_inventory_blocks
    @inventory['complete'] = false
    assert_equal 'blocked', cleanup[:status]
    @inventory['complete'] = true
    @now += 61
    assert_equal 'blocked', cleanup[:status]
  end

  def test_wrong_project_blocks
    @inventory['project_id'] += 1
    assert_equal 'blocked', cleanup[:status]
  end

  def test_unknown_owned_resource_blocks_all_actions
    @inventory['resources'] << @inventory['resources'].first.merge('id' => 999)
    assert_equal({status: 'blocked', actions: []}, cleanup)
  end

  def test_wrong_owner_on_known_id_blocks
    @inventory['resources'].first['labels']['owner'] = 'foreign'
    assert_equal({status: 'blocked', actions: []}, cleanup)
  end

  def test_unrelated_resources_ignored_and_zero_verified
    @inventory['resources'] = [{'id' => 900, 'name' => 'unrelated', 'type' => 'server', 'labels' => {}}]
    assert_equal({status: 'zero_owned_resources', actions: []}, cleanup)
  end

  def test_partial_creation_is_supported
    @ledger = @ledger.take(1)
    @inventory['resources'].select! { |r| r['id'] == @ledger.first['id'] }
    assert_equal @ledger, cleanup[:actions]
  end

  def test_duplicate_inventory_or_ledger_blocks
    @inventory['resources'] << @inventory['resources'].first.dup
    assert_equal 'blocked', cleanup[:status]
    @inventory['resources'].pop
    @ledger << @ledger.first.dup
    assert_equal 'blocked', cleanup[:status]
  end
end
