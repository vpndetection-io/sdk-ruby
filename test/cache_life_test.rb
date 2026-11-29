# frozen_string_literal: true

# A capped answer, a key's past its organization's allowance, ends with the next UTC day or a raised cap,
# so it is cached for a minute at most rather than for the client's TTL, and raises on every hit.

require_relative 'test_helper'

class CacheLifeTest < Minitest::Test
  include TestHelper

  ROUTES = {
    '45.83.91.1' => { body: { 'ip' => '45.83.91.1', 'is_vpn' => false } },
    '45.83.91.2' => { body: { 'ip' => '45.83.91.2', 'is_vpn' => false, 'cap_reached' => false } },
    '45.83.91.3' => { body: { 'ip' => '45.83.91.3', 'cap_reached' => true } },
    # A member the spec no longer has shortens nothing: only cap_reached does.
    '45.83.91.4' => { body: { 'ip' => '45.83.91.4', 'is_vpn' => false, 'trial_expired' => true } },
  }.freeze

  CASES = [
    ['45.83.91.1', 3600, 3600],
    ['45.83.91.2', 3600, 3600],
    ['45.83.91.3', 3600, 60],
    ['45.83.91.4', 3600, 3600],
    ['45.83.91.3', 5, 5],
    ['45.83.91.1', 5, 5],
  ].freeze

  def teardown
    Typhoeus::Expectation.clear
  end

  def test_each_looked_up_answer_is_cached_as_long_as_its_flags_allow
    assert_lives { |client, ip| client.lookup(ip) }
  end

  def test_each_batch_entry_is_cached_as_long_as_its_flags_allow
    assert_lives { |client, ip| client.lookup_batch([ip, '45.83.91.1']) }
  end

  def test_a_capped_answer_is_still_cached_so_a_repeat_sends_nothing_and_raises_again
    calls = stub_lookups(ROUTES)
    client = VPNDetection::Client.new

    first = assert_raises(VPNDetection::Error) { client.lookup('45.83.91.3') }
    again = assert_raises(VPNDetection::Error) { client.lookup('45.83.91.3') }

    assert_equal :quota_exceeded, again.kind
    assert_equal true, again.result.cap_reached
    assert_equal first.result, again.result
    assert_equal 1, calls.length
  end

  private

  # A capped answer raises where it is asked for; what is cached is read off the cache.
  def assert_lives
    stub_lookups(ROUTES)
    CASES.each do |ip, ttl, want|
      client = VPNDetection::Client.new(cache_ttl: ttl)
      before = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      begin
        yield client, ip
      rescue VPNDetection::Error => e
        assert_equal :quota_exceeded, e.kind, ip
      end
      after = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      expires = client.instance_variable_get(:@cache).expiry(ip)

      refute_nil expires, "#{ip} under a #{ttl} s TTL was not cached"
      assert_operator expires, :>=, before + want, "#{ip} under a #{ttl} s TTL"
      assert_operator expires, :<=, after + want, "#{ip} under a #{ttl} s TTL"
    end
  end
end
