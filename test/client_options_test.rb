# frozen_string_literal: true

require_relative 'test_helper'

# The options a client takes are checked where they are set, and a nil is
# always "unset", never a different setting: each of these was measured on 6.1.0.
class ClientOptionsTest < Minitest::Test
  include TestHelper

  def setup
    Typhoeus::Expectation.clear
  end

  def teardown
    Typhoeus::Expectation.clear
  end

  # `timeout: nil` built a client with NO bound at all: a stalled origin held
  # its lookup past 34 s, and the dataset transfer's connect timeout went unset
  # too. Run on a real socket, since a stub never reaches curl; the default is
  # swapped for a short one so the stall is measured in a second.
  def test_a_nil_timeout_is_the_default_and_never_no_bound
    server = TestServer.new(delay: 4)
    with_default_timeout(0.4) do
      client = VPNDetection::Client.new(base_url: server.base_url, timeout: nil, retries: 0, cache: false)
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      error = assert_raises(VPNDetection::Error) { client.lookup('45.83.91.1') }
      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started

      assert_equal :network, error.kind
      assert_operator elapsed, :<, 2, 'the default bound fired, not the origin finishing'
    end
  ensure
    server&.stop
  end

  def test_a_nil_timeout_bounds_the_transfers_connect_phase_and_zero_stays_no_bound
    transport = ->(timeout) { VPNDetection::Client.new(timeout: timeout).instance_variable_get(:@transport) }

    assert_equal 30, transport.call(nil).lookup_request('45.83.91.1').options[:timeout]
    assert_equal 30, transport.call(nil).storage_request('https://example.invalid/blob').options[:connecttimeout]
    assert_equal 0, transport.call(0).lookup_request('45.83.91.1').options[:timeout], '0 is the documented no bound'
    assert_equal 7, transport.call(7).lookup_request('45.83.91.1').options[:timeout]
  end

  # The options the contract's Cache paragraph names: a TTL of 0, NaN, -1 and 1 ns,
  # and a size of 0 and 1.5. 6.1.0 built a client for each, and it kept nothing,
  # raised a raw TypeError on every lookup, or cut the size with `to_i`.
  def test_a_cache_option_that_cannot_hold_an_answer_is_refused_where_the_client_is_built
    ttls = [0, 0.0, Float::NAN, -1, 1e-9, 0.0005, Float::INFINITY, -Float::INFINITY, nil, '60', '', true,
            Complex(60, 0), Object.new, [60]]
    ttls.each do |value|
      error = assert_raises(ArgumentError, "cache_ttl #{value.inspect}") { VPNDetection::Client.new(cache_ttl: value) }
      assert_match(/cache_ttl/, error.message)
    end
    sizes = [0, -1, 1.5, 0.5, Float::NAN, Float::INFINITY, '5', '', true, nil, Object.new, [5], 5r]
    sizes.each do |value|
      error = assert_raises(ArgumentError, "cache_max_size #{value.inspect}") do
        VPNDetection::Client.new(cache_max_size: value)
      end
      assert_match(/cache_max_size/, error.message)
    end
  end

  # The same harness reads the options a cache holds, or a refusal proves nothing.
  def test_a_cache_option_that_can_hold_an_answer_builds_and_keeps_it
    [[1, 1], [10_000, 3600], [2, 0.05], [5, 1.5], [2**70, 2**70], [3, 1e300]].each do |size, ttl|
      calls = stub_lookups('8.8.8.8' => { body: { 'ip' => '8.8.8.8', 'is_vpn' => true } })
      client = VPNDetection::Client.new(cache_max_size: size, cache_ttl: ttl)
      2.times { client.lookup('8.8.8.8') }
      assert_equal 1, calls.length, "size #{size}, ttl #{ttl}: the second lookup was a hit"
      Typhoeus::Expectation.clear
    end
  end

  # A millisecond is the shortest life: below it an entry is stale before a second lookup can reach it.
  def test_the_shortest_cache_life_is_a_millisecond
    assert_instance_of VPNDetection::Client, VPNDetection::Client.new(cache_ttl: 0.001)
    assert_raises(ArgumentError) { VPNDetection::Client.new(cache_ttl: 0.000999) }
  end

  # With the cache off its options are never read, as the README says it is disabled.
  def test_a_disabled_cache_reads_no_option
    assert_instance_of VPNDetection::Client, VPNDetection::Client.new(cache: false, cache_ttl: 0, cache_max_size: 0)
  end

  # `concurrency || @concurrency` read false as unset, so a per-call `false`
  # ran at the client's concurrency, though the constructor refuses it.
  # A logger prints this error and its cause, so neither repeats a base URL that may hold a login.
  def test_a_base_url_holding_a_login_is_refused_without_it
    { URI::InvalidURIError => ['https://user:s3cretpw@bad host', 'https://user:s3cretpw%40host',
                               'https://user:s3cretpw@host:x', "https://user:s3cretpw@host/\u00e9"],
      ArgumentError => ["https://user:s3cretpw@h\xE9st", 'https://user:s3cretpw@host'.encode('UTF-16LE'),
                        'https://user:s3cretpw%40host'.encode('UTF-32LE')] }.each do |refusal, urls|
      urls.each do |url|
        error = assert_raises(refusal, url.inspect) { VPNDetection::Client.new(base_url: url) }

        refute_includes error.full_message(highlight: false).b.delete("\0"), 's3cretpw', url.inspect
        assert_nil error.cause, url.inspect
      end
    end
    error = assert_raises(URI::InvalidURIError) { VPNDetection::Client.new(base_url: 'https://bad host') }
    assert_includes error.message, 'bad host', 'a URL with no login is still named'
  end

  def test_a_per_call_concurrency_of_false_is_refused_and_only_nil_is_unset
    calls = stub_lookups('8.8.8.8' => { body: { 'ip' => '8.8.8.8' } })
    client = VPNDetection::Client.new(cache: false)

    [false, 0, -1, 1.5, '2', Float::NAN].each do |value|
      error = assert_raises(VPNDetection::Error, "concurrency #{value.inspect}") do
        client.lookup_batch(['8.8.8.8'], concurrency: value)
      end
      assert_equal :bad_request, error.kind
    end
    assert_empty calls, 'no refused concurrency reached the network'
    assert_equal ['8.8.8.8'], client.lookup_batch(['8.8.8.8'], concurrency: nil).keys, 'nil is the client setting'
    assert_raises(ArgumentError) { VPNDetection::Client.new(concurrency: false) }
  end

  private

  def with_default_timeout(seconds)
    original = VPNDetection::DEFAULT_TIMEOUT
    VPNDetection.send(:remove_const, :DEFAULT_TIMEOUT)
    VPNDetection.const_set(:DEFAULT_TIMEOUT, seconds)
    yield
  ensure
    VPNDetection.send(:remove_const, :DEFAULT_TIMEOUT)
    VPNDetection.const_set(:DEFAULT_TIMEOUT, original)
  end
end
