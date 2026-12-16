# frozen_string_literal: true
require 'minitest/autorun'
# Standalone test of command selection and parsing, not the Cinc runtime.
module Inspec
  def self.resource(_)
    Class.new do
      def self.name(*) = nil
      attr_accessor :inspec
    end
  end
end
require_relative '../../profiles/host/libraries/host_observations'

class ProductionHostObservationsTest < Minitest::Test
  Result = Struct.new(:exit_status, :stdout)
  class Transport
    attr_reader :calls
    def initialize(result)
      @result = result
      @calls = []
    end
    def command(cmd)
      @calls << cmd
      @result
    end
  end
  def resource(output, status: 0, mode: 'production')
    @transport = Transport.new(Result.new(status, output))
    HostObservations.new([], mode).tap { |r| r.inspec = @transport }
  end
  def test_run_binding_requires_exact_remote_output
    challenge = 'a' * 64
    assert resource(challenge).run_binding(challenge)
    assert_equal ["/usr/bin/printf '%s' '#{challenge}'"], @transport.calls
    refute resource(challenge + "\n").run_binding(challenge)
    refute resource(challenge, status: 1).run_binding(challenge)
  end
  def test_run_binding_rejects_invalid_input_before_transport
    refute resource('').run_binding('invalid; id')
    assert_empty @transport.calls
    refute resource('', mode: 'fixture').run_binding('a' * 64)
    assert_empty @transport.calls
  end
  def test_production_firewall
    r = resource('{"nftables":[{"chain":{"hook":"input","family":"inet","policy":"drop"}}]}')
    assert_equal({ipv4: true, ipv6: true}, r.firewall)
    assert_equal ['/usr/bin/sudo -n /usr/sbin/nft -j list ruleset'], @transport.calls
  end
  def test_fixture_firewall_unchanged
    r = resource('{"nftables":[]}', mode: 'fixture')
    assert_equal({ipv4: false, ipv6: false}, r.firewall)
    assert_equal ['/usr/bin/sudo -n /usr/local/sbin/lab-read firewall'], @transport.calls
  end
  def test_postgres
    r = resource("localhost,127.0.0.1\n")
    assert_equal [true,true], r.service_bindings('postgres')
    assert_equal ["/usr/bin/sudo -n -u postgres /usr/bin/psql -X -w -At -h /var/run/postgresql -p 5432 -d postgres -c 'SHOW listen_addresses'"], @transport.calls
  end
  def test_redis
    r = resource("bind\n127.0.0.1 ::1\n")
    assert_equal [true,true], r.service_bindings('redis')
    assert_equal ['/usr/bin/redis-cli -h 127.0.0.1 -p 6379 --raw CONFIG GET bind'], @transport.calls
  end
  def test_redis_auth_required = assert_nil(resource("NOAUTH Authentication required.\n").service_bindings('redis'))
  def test_postgres_denied = assert_nil(resource('localhost', status: 1).service_bindings('postgres'))
  def test_firewall_denied = assert_nil(resource('{}', status: 1).firewall)
  def test_unknown_service
    assert_nil resource('').service_bindings('redis;id')
    assert_empty @transport.calls
  end
  def test_unknown_mode = assert_raises(ArgumentError) { HostObservations.new([], 'other') }
end
