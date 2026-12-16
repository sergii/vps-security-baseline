# frozen_string_literal: true
require 'minitest/autorun'
require 'rbconfig'
require_relative '../../scripts/production_host_execution'

class ProductionHostExecutionTest < Minitest::Test
  E = ProductionHostExecution
  def setup
    @root = Dir.mktmpdir
    @id = 'a' * 64
    @candidate = { argv: %w[docker run --rm image exec], directory: @root }
  end

  def teardown = FileUtils.remove_entry(@root)

  def test_subprocess_status
    assert_equal 100, E.invoke([RbConfig.ruby, '-e', 'exit 100'], timeout: 2)
  end

  def test_subprocess_timeout
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    assert_nil E.invoke([RbConfig.ruby, '-e', 'sleep 30'], timeout: 0.1)
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :<, 2
  end

  def test_capture_empty_success_is_not_an_error
    assert_equal '', E.capture([RbConfig.ruby, '-e', 'exit 0'], @root)
  end

  def test_capture_empty_failure_is_not_proof_of_removal
    assert_nil E.capture([RbConfig.ruby, '-e', 'exit 1'], @root)
  end

  def test_capture_rejects_oversized_metadata
    assert_nil E.capture([RbConfig.ruby, '-e', 'print "x" * 1025'], @root)
  end

  def test_cleanup_uses_real_empty_subprocess_output
    commands = []
    original = E.method(:invoke)
    invoke = lambda do |argv, **options|
      commands << argv
      command = case argv[1, 2]
                when %w[container inspect]
                  "puts '#{@id} token exited 0 false'"
                when %w[container rm], %w[container ls]
                  'exit 0'
                else
                  flunk 'unexpected command'
                end
      original.call([RbConfig.ruby, '-e', command], **options)
    end
    E.stub(:invoke, invoke) do
      assert E.cleanup('owned', 'token', @root)
    end
    assert_includes commands, ['docker', 'container', 'rm', '--force', @id]
  end

  def simulate(start: 0, final_exit: '0', cleanup: true, owner: true)
    calls = []
    token = nil
    invoke = lambda do |argv, **_options|
      calls << argv
      if argv[1] == 'create'
        token = argv[argv.index('--label') + 1].split('=').last
        0
      elsif argv[1] == 'start'
        start
      elsif argv[1, 2] == %w[container rm]
        cleanup ? 0 : 1
      else
        flunk 'unexpected Docker command'
      end
    end
    inspect = 0
    capture = lambda do |argv, _directory|
      calls << argv
      if argv[1, 2] == %w[container inspect]
        inspect += 1
        "#{@id} #{owner ? token : 'other'} #{inspect == 1 ? 'created 0' : "exited #{final_exit}"} false"
      else
        ''
      end
    end
    result = E.stub(:invoke, invoke) do
      E.stub(:capture, capture) { E.execute(@candidate, timeout: 1) }
    end
    [result, calls]
  end

  def test_confirmed_exit_and_exact_container_cleanup
    result, calls = simulate(start: 100, final_exit: '100')
    assert_equal({native_exit: 100, state: 'exited', cleanup_confirmed: true}, result)
    assert_includes calls, ['docker', 'container', 'rm', '--force', @id]
    refute_includes calls.first, '--rm'
  end

  def test_timeout_cannot_admit_native_exit
    result, = simulate(start: nil)
    assert_equal({native_exit: nil, state: 'timeout_or_signal', cleanup_confirmed: true}, result)
  end

  def test_mismatched_exit_is_error
    result, = simulate(start: 0, final_exit: '100')
    assert_nil result[:native_exit]
    assert_equal 'execution_error', result[:state]
  end

  def test_cleanup_failure_invalidates_success
    result, = simulate(cleanup: false)
    assert_equal({native_exit: nil, state: 'cleanup_unconfirmed', cleanup_confirmed: false}, result)
  end

  def test_foreign_container_is_never_started_or_removed
    result, calls = simulate(owner: false)
    assert_nil result[:native_exit]
    refute calls.any? { |argv| argv[1] == 'start' || argv[1, 2] == %w[container rm] }
  end
end
