# frozen_string_literal: true
require 'minitest/autorun'
require 'socket'
require 'json'
require 'uri'
require_relative '../../scripts/hetzner_inventory'

# Real loopback HTTP, not a mock of the pagination parser or Net::HTTP.
class HetznerInventoryTest < Minitest::Test
  def setup
    @token = 'a' * 64
    @binding = {'project_id' => 42, 'token_sha256' => Digest::SHA256.hexdigest(@token)}
    @calls = Queue.new
    @mode = :normal
    @server = TCPServer.new('127.0.0.1', 0)
    @thread = Thread.new do
      loop do
        connection = @server.accept
        begin
          request = connection.gets
          headers = {}
          while (line = connection.gets) && line != "\r\n"
            key, value = line.split(':', 2)
            headers[key.downcase] = value.strip
          end
          method, path = request.split
          @calls << [method, path]
          status, body = response(method, path, headers)
          connection.write("HTTP/1.1 #{status} Fixture\r\nContent-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n")
          connection.write(body)
        rescue IOError, SystemCallError
          # Client may terminate an oversized or invalid response.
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
  end

  def response(method, path, headers)
    return [403, '{}'] unless method == 'GET' && headers['authorization'] == "Bearer #{@token}"
    uri = URI(path)
    type = uri.path.split('/').last
    page = Integer(URI.decode_www_form(uri.query).to_h.fetch('page'))
    return [429, '{"secret":"CANARY"}'] if @mode == :rate_limit && type == 'networks'
    return [403, '{}'] if @mode == :denied
    return [302, '{}'] if @mode == :redirect
    return [200, 'x' * (HetznerInventory::MAX_BYTES + 1)] if @mode == :oversize
    return [200, '{"servers":[],"servers":[]}'] if @mode == :duplicate_json
    count = @mode == :empty ? 0 : type == 'servers' ? 51 : 1
    last = [(count + 49) / 50, 1].max
    rows = Array.new([50, count - (page - 1) * 50].min) do |index|
      id = (page - 1) * 50 + index + 1
      {'id' => id, 'name' => "#{type}-#{id}", 'labels' => {'owner' => 'fixture', 'unrelated' => 'CANARY'},
       'root_password' => 'CANARY'}
    end
    meta = {'page' => page, 'per_page' => 50, 'previous_page' => page == 1 ? nil : page - 1,
      'next_page' => page == last ? nil : page + 1, 'last_page' => last, 'total_entries' => count}
    if type == 'servers'
      case @mode
      when :unknown_total then meta['total_entries'] = nil
      when :missing_next then meta.delete('next_page')
      when :loop then meta['next_page'] = page
      when :changed_count then meta['total_entries'] += 1 if page == 2
      when :duplicate_id then rows.first['id'] = 1 if page == 2
      when :partial then rows.pop if page == 1
      when :bad_label then rows.first['labels']['owner'] = 1
      end
    end
    [200, JSON.generate(type => rows, 'meta' => {'pagination' => meta})]
  end

  def read
    HetznerInventory.read(project_id: 42, token: @token, trusted_binding: @binding, fixture_port: @server.addr[1])
  end

  def test_complete_paginated_inventory_and_projection
    result = read
    assert_equal 'ok', result[:status]
    assert_equal true, result[:inventory]['complete']
    assert_equal 53, result[:inventory]['resources'].size
    assert_equal 42, result[:inventory]['project_id']
    refute_includes JSON.generate(result), 'CANARY'
    refute_includes JSON.generate(result), @token
    paths = Array.new(@calls.size) { @calls.pop }
    assert_equal [['GET', '/v1/servers?page=1&per_page=50'], ['GET', '/v1/servers?page=2&per_page=50'],
      ['GET', '/v1/firewalls?page=1&per_page=50'], ['GET', '/v1/networks?page=1&per_page=50']], paths
  end

  def test_verified_empty_scope
    @mode = :empty
    result = read
    assert_equal 'ok', result[:status]
    assert_empty result[:inventory]['resources']
    assert_equal 3, @calls.size
  end

  def test_untrusted_project_or_token_never_contacts_api
    @binding['project_id'] = 43
    assert_equal({status: 'error'}, read)
    @binding['project_id'] = 42
    @binding['token_sha256'] = 'wrong'
    assert_equal({status: 'error'}, read)
    assert @calls.empty?
  end

  def test_missing_token
    @token = ''
    assert_equal({status: 'missing_credentials'}, read)
    assert @calls.empty?
  end

  def test_incomplete_inventory_is_not_empty_inventory
    %i[unknown_total rate_limit denied].each do |mode|
      @mode = mode
      assert_equal({status: 'unavailable'}, read, mode.to_s)
    end
  end

  def test_invalid_pages_fail_closed
    %i[missing_next loop changed_count duplicate_id partial bad_label].each do |mode|
      @mode = mode
      assert_equal({status: 'error'}, read, mode.to_s)
    end
  end

  def test_redirect_oversize_and_duplicate_json_fail_closed
    %i[redirect oversize duplicate_json].each do |mode|
      @mode = mode
      assert_equal({status: 'error'}, read, mode.to_s)
    end
  end
end
