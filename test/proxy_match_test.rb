# frozen_string_literal: true

# How an address matched a residential or mobile proxy network: `match`, on the two details that have it.

require_relative 'test_helper'

class ProxyMatchTest < Minitest::Test
  include TestHelper

  IP = '45.83.91.1'
  PROXY = { 'provider' => 'oxylabs', 'provider_name' => 'Oxylabs', 'first_seen' => '2026-09-01',
            'last_seen' => '2026-11-16', 'hits' => 41, 'hits_days_pct' => 57, 'providers_num' => 3 }.freeze

  def teardown
    Typhoeus::Expectation.clear
  end

  def lookup(member, detail)
    Typhoeus::Expectation.clear
    stub_lookups(IP => { body: { 'ip' => IP, "is_#{member}" => true, member => detail } })
    VPNDetection::Client.new(cache: false, retries: 0).lookup(IP).public_send(member)
  end

  def test_a_match_that_is_null_or_no_string_is_a_server_error
    %w[resproxy mobproxy].each do |member|
      [nil, 1, true, ['block']].each do |value|
        error = assert_raises(VPNDetection::Error, "#{member}: #{value.inspect}") do
          lookup(member, PROXY.merge('match' => value))
        end
        assert_equal :server_error, error.kind, "#{member}: #{value.inspect}"
      end
    end
  end

  def test_dcproxy_reads_as_absent
    refute lookup('dcproxy', PROXY).key?('match')
  end

  def test_the_generated_detail_carries_match_and_keeps_an_unknown_value
    given = VPNDetection::ProxyDetail.build_from_hash(PROXY.merge('match' => 'range'))

    assert_equal 'range', given.match
    assert_equal 'range', given.to_hash[:match]
    refute_equal given, VPNDetection::ProxyDetail.build_from_hash(PROXY.merge('match' => 'block'))
    assert_nil VPNDetection::ProxyDetail.new(provider: 'oxylabs').match
  end
end
