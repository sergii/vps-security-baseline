# frozen_string_literal: true
require 'minitest/autorun'
require_relative '../../scripts/c1-lease'

class C1LeaseTest < Minitest::Test
  def setup
    @now = Time.utc(2026, 12, 14, 13)
    @resource = { type: 'server', name: 'vps-lab-mock-run-hardened',
      labels: { 'owner' => C1Lease::OWNER, 'run_id' => 'mock-run',
                'created_at' => '20261214t120000z', 'expires_at' => '20261214t130000z' } }
  end

  def eligible?
    C1Lease.expired?(@resource, now: @now, run_id: 'mock-run')
  end

  def test_expired_owned_resource
    assert eligible?
  end

  def test_unexpired
    @now -= 1
    refute eligible?
  end

  def test_foreign_owner
    @resource[:labels]['owner'] = 'foreign'
    refute eligible?
  end

  def test_foreign_run
    @resource[:labels]['run_id'] = 'other-run'
    refute eligible?
  end

  def test_wrong_name
    @resource[:name] = 'production'
    refute eligible?
  end

  def test_unknown_type
    @resource[:type] = 'volume'
    refute eligible?
  end

  def test_invalid_calendar
    @resource[:labels]['expires_at'] = '20260230t130000z'
    refute eligible?
  end

  def test_overlong_lease
    @resource[:labels]['created_at'] = '20261214t100000z'
    refute eligible?
  end

  def test_missing_expiry
    @resource[:labels].delete('expires_at')
    refute eligible?
  end
end
