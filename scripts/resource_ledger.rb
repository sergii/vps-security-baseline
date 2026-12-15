# frozen_string_literal: true
require 'json'
require 'tempfile'
require_relative 'lab_preflight'
require_relative 'strict_json'

# Private local durable journal. The operator/executor owns the directory.
# A create intent is persisted before a provider request. A crash between
# provider creation and ID confirmation leaves an unresolved intent, which
# blocks automatic cleanup/zero-resource claims until reconciled manually.
class ResourceLedger
  MAX_BYTES = 65_536
  class Invalid < StandardError; end
  class Busy < Invalid; end

  def initialize(directory, request)
    raise Invalid unless LabPreflight.valid_request?(request)
    @directory = File.expand_path(directory)
    @request = JSON.parse(JSON.generate(request))
    stat = File.lstat(@directory)
    raise Invalid unless stat.directory? && stat.uid == Process.uid && (stat.mode & 0o777) == 0o700
    @path = File.join(@directory, 'ledger.json')
    @lock = File.join(@directory, 'ledger.lock')
  end

  def synchronize(nonblock: false)
    File.open(@lock, File::RDWR | File::CREAT | File::NOFOLLOW, 0o600) do |lock|
      raise Invalid unless lock.stat.file? && lock.stat.uid == Process.uid && (lock.stat.mode & 0o777) == 0o600
      acquired = lock.flock(File::LOCK_EX | (nonblock ? File::LOCK_NB : 0))
      raise Busy unless acquired
      yield
    end
  rescue SystemCallError, IOError, JSON::ParserError, ArgumentError, TypeError
    raise Invalid, 'ledger unavailable or invalid'
  end

  def create!
    synchronize do
      raise Invalid if File.exist?(@path) || File.symlink?(@path)
      persist({'version' => 1, 'request' => @request, 'state' => 'open', 'pending' => nil, 'resources' => []})
    end
  end

  def snapshot
    synchronize { load_state }
  end

  def begin_create!(type, name)
    synchronize do
      state = load_state
      intent = {'type' => type, 'name' => name}
      raise Invalid unless state['state'] == 'open' && state['pending'].nil? && valid_intent?(intent)
      raise Invalid if state['resources'].any? { |r| r.slice('type', 'name') == intent }
      state['pending'] = intent
      persist(state)
    end
  end

  def confirm_created!(type, name, id)
    synchronize do
      state = load_state
      intent = {'type' => type, 'name' => name}
      raise Invalid unless state['state'] == 'open' && state['pending'] == intent && LabPreflight.positive_id?(id)
      raise Invalid if state['resources'].any? { |r| r['type'] == type && r['id'] == id }
      state['resources'] << intent.merge('id' => id)
      state['pending'] = nil
      persist(state)
    end
  end

  # Seal only after the provisioning executor has stopped. An unresolved
  # intent is deliberately not discarded by an automatic recovery path.
  def seal!
    synchronize do
      state = load_state
      raise Invalid unless state['pending'].nil?
      state['state'] = 'sealed'
      persist(state)
    end
  end

  # Expiry fences future cooperating create intents, but does not
  # resolve uncertain requests that may have reached the provider.
  def expire!(now: Time.now.utc)
    synchronize(nonblock: true) do
      state = load_state
      return 'not_expired' if now < LabPreflight.timestamp(@request.fetch('expires_at'))
      return 'unresolved_intent' unless state['pending'].nil?
      if state['state'] == 'open'
        state['state'] = 'sealed'
        persist(state)
      end
      'sealed'
    end
  end

  # Hold the same lock across cleanup to serialize cooperating executors.
  def with_sealed(nonblock: false)
    synchronize(nonblock: nonblock) do
      state = load_state
      raise Invalid unless state['state'] == 'sealed' && state['pending'].nil?
      yield state
    end
  end

  private

  def valid_intent?(intent)
    intent.is_a?(Hash) && intent.keys.sort == %w[name type] && LabPreflight::TYPES.include?(intent['type']) &&
      LabPreflight::VARIANTS.any? { |v| intent['name'] == "vps-lab-#{@request['run_id']}-#{v}" }
  end

  def validate!(state)
    raise Invalid unless state.is_a?(Hash) && state.keys.sort == %w[pending request resources state version] &&
      state['version'].eql?(1) && LabPreflight.valid_request?(state['request']) && state['request'] == @request &&
      %w[open sealed].include?(state['state']) && state['resources'].is_a?(Array) && state['resources'].size <= 6
    rows = state['resources']
    raise Invalid unless rows.all? { |r| r.is_a?(Hash) && r.keys.sort == %w[id name type] &&
      valid_intent?(r.slice('type', 'name')) && LabPreflight.positive_id?(r['id']) }
    raise Invalid unless rows.map { |r| [r['type'], r['id']] }.uniq.size == rows.size &&
      rows.map { |r| [r['type'], r['name']] }.uniq.size == rows.size
    pending = state['pending']
    raise Invalid unless pending.nil? || (state['state'] == 'open' && valid_intent?(pending) &&
      rows.none? { |r| r.slice('type', 'name') == pending })
    state
  end

  def load_state
    File.open(@path, File::RDONLY | File::NOFOLLOW) do |file|
      stat = file.stat
      raise Invalid unless stat.file? && stat.uid == Process.uid && (stat.mode & 0o777) == 0o600 && stat.size <= MAX_BYTES
      raw = file.read(MAX_BYTES + 1)
      raise Invalid unless raw && raw.bytesize <= MAX_BYTES
      validate!(AuditStrictJSON.parse(raw))
    end
  end

  def persist(state)
    validate!(state)
    Tempfile.create(['.ledger-', '.tmp'], @directory, mode: File::RDWR, perm: 0o600) do |file|
      file.write(JSON.generate(state) + "\n")
      file.flush
      file.fsync
      File.rename(file.path, @path)
      File.open(@directory, File::RDONLY) { |dir| dir.fsync }
    end
    state
  end
end
