# frozen_string_literal: true

require 'ipaddr'
require_relative 'test_helper'

class IpAddrTest < Minitest::Test
  include TestHelper

  def setup
    @calls = stub_lookups('8.8.8.8' => { body: { 'ip' => '8.8.8.8' } })
    @client = VPNDetection::Client.new(retries: 0)
  end

  def teardown
    Typhoeus::Expectation.clear
  end

  def test_a_prefix_is_never_looked_up_as_its_first_address
    %w[8.8.8.0/24 10.1.2.0/24 2606:4700::/32 fc00::/7].each do |prefix|
      network = IPAddr.new(prefix)
      error = assert_raises(VPNDetection::Error) { @client.lookup(network) }
      assert_equal :bad_request, error.kind
      assert_nil error.status
      refute @client.bogon?(network)
    end
    assert_empty @calls
  end

  def test_an_ipaddr_and_its_text_share_a_cache_entry
    @client.lookup('8.8.8.8')
    assert_equal '8.8.8.8', @client.lookup(IPAddr.new('8.8.8.8')).ip
    assert_equal 1, @calls.length
  end

  def test_a_batch_answers_under_the_original_keys_and_preserves_a_prefix
    asked = [IPAddr.new('8.8.8.8'), '8.8.8.8', IPAddr.new('10.0.0.0/8')]
    answers = @client.lookup_batch(asked)
    assert_equal asked, answers.keys
    assert_equal '8.8.8.8', answers.fetch(asked.first).ip
    assert_equal :bad_request, answers.fetch(asked.last).kind
    assert_equal 400, answers.fetch(asked.last).status
    assert_equal ["#{BASE_URL}/batch"], @calls
  end
end
