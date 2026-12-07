# frozen_string_literal: true

require_relative 'test_helper'
require 'vpndetection/middleware'

# What the middleware refuses where it is built, and what nil means in its
# options: unset, so the request path's own default and never the client's.
# Each was measured on 6.1.0.
class MiddlewareOptionsTest < Minitest::Test
  include TestHelper

  PUBLIC_IP = '45.83.91.1'
  Req = Struct.new(:headers, :ip)
  SELECTORS = VPNDetection::Middleware::Selectors.new do |request|
    VPNDetection::Middleware::RequestView.new(header: ->(_name) {}, framework_ip: -> { request.ip })
  end

  def setup
    Typhoeus::Expectation.clear
  end

  def teardown
    Typhoeus::Expectation.clear
  end

  def core(**options)
    VPNDetection::Middleware::Core.new(SELECTORS.default, **options)
  end

  def request
    Req.new({}, PUBLIC_IP)
  end

  # `retries: nil` fell to the client's 2, so a 500 origin was sent three requests.
  def test_a_nil_retries_is_the_middlewares_none_and_never_the_clients_two
    server = TestServer.new(delay: 0) { |_path, _body| [500, '{"error":"down"}'] }

    [{ retries: nil }, {}].each do |options|
      server.paths.clear
      lookup = core(base_url: server.base_url, **options).evaluate(request)
      assert_equal :server_error, lookup.error.kind
      assert_equal 1, server.paths.length, "#{options.inspect}: a 500 is sent once"
    end
    server.paths.clear
    core(base_url: server.base_url, retries: 1).evaluate(request)
    assert_equal 2, server.paths.length, 'a retries of 1 is one more attempt'
  ensure
    server&.stop
  end

  # `timeout: nil` fell to the client's 30 s: the README promises 2.5.
  def test_a_nil_timeout_is_the_middlewares_two_and_a_half_seconds
    server = TestServer.new(delay: 6)
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    lookup = core(base_url: server.base_url, timeout: nil).evaluate(request)
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started

    assert_kind_of VPNDetection::Error, lookup.error, 'the lookup was bounded and failed open'
    assert_equal :network, lookup.error.kind
    assert_operator elapsed, :>, 2, 'held for the middleware default, not cut short'
    assert_operator elapsed, :<, 4, 'and not for the client default'
  ensure
    server&.stop
  end

  def test_a_zero_timeout_is_the_clients_no_bound
    transport = core(timeout: 0).instance_variable_get(:@client).instance_variable_get(:@transport)
    assert_equal 0, transport.lookup_request(PUBLIC_IP).options[:timeout]
    default = core.instance_variable_get(:@client).instance_variable_get(:@transport)
    assert_equal 2.5, default.lookup_request(PUBLIC_IP).options[:timeout]
  end

  BAD_CONDITIONS = {
    'a bound of nil' => { resproxy: { hits: { gte: nil } } },
    'a bound with both ends nil' => { resproxy: { hits: { gte: nil, lte: nil } } },
    'a bound with no limit beside a real term' => { is_resproxy: true, resproxy: { hits: { gte: nil } } },
    'a NaN gte' => { resproxy: { hits: { gte: Float::NAN } } },
    'a NaN lt' => { resproxy: { hits: { lt: Float::NAN } } },
    'an infinite lte' => { resproxy: { hits: { lte: Float::INFINITY } } },
    'a string limit' => { resproxy: { hits: { gte: 'x' } } },
    'a numeric string limit' => { resproxy: { hits: { gte: '5' } } },
    'a true limit' => { resproxy: { hits: { gte: true } } },
    'a false limit' => { resproxy: { hits: { gte: false } } },
    'an array limit' => { resproxy: { hits: { gte: [] } } },
    'a range limit' => { resproxy: { hits: { gte: 1..9 } } },
    'a complex limit' => { resproxy: { hits: { gte: Complex(1, 1) } } },
    'a bad limit in one condition of a list' => [{ is_tor: true }, { resproxy: { hits: { gte: 'x' } } }],
    'a string' => 'x',
    'a number' => 5,
    'true' => true,
    'an object' => Object.new,
    'a list holding a string' => [{ is_tor: true }, 'x'],
    'a list holding a list' => [[{ is_tor: true }]],
    'a list of nothing' => [nil, false],
  }.freeze

  def test_a_condition_that_cannot_work_is_refused_where_the_middleware_is_built
    BAD_CONDITIONS.each do |name, condition|
      assert_raises(ArgumentError, name) { core(block_condition: condition) }
    end
  end

  # The same harness reads the well-formed conditions the refused ones were cut from.
  def test_the_conditions_the_refused_ones_were_cut_from_build_and_block
    answer = { 'ip' => PUBLIC_IP, 'is_resproxy' => true, 'resproxy' => { 'hits' => 7 } }
    [{ resproxy: { hits: { gte: 5 } } }, { resproxy: { hits: { gte: nil, lte: 9 } } }, { resproxy: { hits: { gt: 6.5 } } },
     { resproxy: { hits: { 'lt' => 8r } } }, [{ is_resproxy: false, is_vpn: true }, { resproxy: { hits: { gte: 7 } } }]].each do |condition|
      calls = stub_lookups(PUBLIC_IP => { body: answer })
      lookup = core(block_condition: condition, client: VPNDetection::Client.new(cache: false, retries: 0))
               .evaluate(request)

      assert_equal 1, calls.length, condition.inspect
      assert_predicate lookup, :blocked?, condition.inspect
      Typhoeus::Expectation.clear
    end
  end

  # `skip: 5` raised NoMethodError on every request, an `ip_selector` the same.
  def test_a_skip_or_an_ip_selector_that_cannot_be_called_is_refused_where_the_middleware_is_built
    [5, true, false, 'x', Object.new].each do |value|
      assert_raises(ArgumentError, "skip #{value.inspect}") { core(skip: value) }
      assert_raises(ArgumentError, "ip_selector #{value.inspect}") { core(ip_selector: value) }
    end
    calls = stub_lookups(PUBLIC_IP => { body: { 'ip' => PUBLIC_IP } })
    client = VPNDetection::Client.new(cache: false, retries: 0)

    assert_nil core(client: client, skip: ->(_) { true }).evaluate(request), 'a callable skip claims'
    assert_empty calls
    assert_equal PUBLIC_IP, core(client: client, skip: nil, ip_selector: nil).evaluate(request).ip
    assert_equal PUBLIC_IP, core(client: client, ip_selector: ->(_) { PUBLIC_IP }).evaluate(request).ip
    assert_equal 2, calls.length
  end
end
