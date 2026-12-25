# frozen_string_literal: true

# Text that is no IP address is refused before anything is sent. The address is a path of its own on the
# API, so `lookup('myip')` answered for the caller's own address.

require_relative 'test_helper'
require 'vpndetection/middleware'

class NotAnAddressTest < Minitest::Test
  include TestHelper

  CASES = TestHelper::CORPUS.fetch('notAddresses')

  def setup
    Typhoeus::Config.block_connection = true
    @calls = []
    # Answers whatever it is asked, as the API does for `myip`.
    Typhoeus.stub(%r{\A#{Regexp.escape(BASE_URL)}/}).and_return do |request|
      @calls << request.url
      json_response(200, { 'ip' => '45.83.91.1', 'is_vpn' => true })
    end
    @client = VPNDetection::Client.new(api_key: 'k_address', cache: false, retries: 2)
  end

  def teardown
    Typhoeus::Config.block_connection = false
    Typhoeus::Expectation.clear
  end

  def test_lookup_refuses_every_text_that_is_no_address
    expect = CASES.fetch('expect')
    CASES.fetch('texts').each do |text|
      error = assert_raises(VPNDetection::Error, text.inspect) { @client.lookup(text) }

      assert_equal expect['kind'], error.kind.to_s, text.inspect
      assert_equal expect['retryable'], error.retryable?, text.inspect
      assert_nil error.status, text.inspect
      assert_equal expect['message'], error.message, "#{text.inspect}: the text given is no part of it"
    end
    assert_equal expect['requests'], @calls.length, @calls.inspect

    # The options are still checked first.
    assert_raises(ArgumentError) { @client.lookup('myip', timeout: -1) }
    assert_raises(ArgumentError) { @client.lookup('myip', retries: -1) }
    assert_raises(ArgumentError) { @client.lookup('myip', user_agent: 1) }
  end

  def test_lookup_refuses_what_is_no_string_of_an_address
    [nil, :myip, 134_744_072, ['8.8.8.8'], '8.8.8.8'.encode(Encoding::UTF_16LE),
     '8.8.8.8'.encode(Encoding::UTF_16), "8.8.8.8\u0000", "8.8.8.8\n", '[2606:4700:4700::1111]'].each do |ip|
      error = assert_raises(VPNDetection::Error, ip.inspect) { @client.lookup(ip) }
      assert_equal :bad_request, error.kind, ip.inspect
    end
    assert_empty @calls
  end

  # An answer a batch cached under such a text is not served to a lookup either.
  def test_lookup_refuses_text_a_batch_has_cached
    Typhoeus::Expectation.clear
    Typhoeus.stub("#{BASE_URL}/batch").and_return do
      json_response(200, { 'results' => { 'myip' => { 'ip' => '45.83.91.1' } }, 'errors' => {} })
    end
    client = VPNDetection::Client.new(api_key: 'k_address')
    assert_instance_of VPNDetection::Result, client.lookup_batch(['myip']).fetch('myip')

    assert_raises(VPNDetection::Error) { client.lookup('myip') }
  end

  def test_the_middleware_fails_as_a_failed_lookup_does_with_nothing_sent
    ['myip', '8.8.8', 'example.com', '8.8.8.8%eth0'].each do |text|
      [false, true].each do |fail_closed|
        core = VPNDetection::Middleware::Core.new(->(_r) { text }, client: @client, fail_closed: fail_closed,
                                                                   block_condition: { is_vpn: true })
        lookup = core.evaluate(Object.new)

        assert_equal fail_closed, lookup.blocked?, text
        assert_equal :bad_request, lookup.error.kind, text
        assert_nil lookup.result, text
      end
    end
    assert_empty @calls
  end

  # A guard on the refusal: an address the API reads must never meet it. isBogon's public cases hold a few
  # texts that are no address, which are the only ones refused.
  def test_every_address_of_the_shared_cases_is_still_looked_up
    junk = ['10.0.0.1%eth0', '0x0a.0.0.1', '1e1.0.0.1', ' 10.0.0.1', "10.0.0.1\n", '::1:', ':1::2',
            '10.1', '9009', '1.2.3', '10.0.0.01e0']
    addresses = %w[isBogon ipv4Mapped].flat_map { |section| CORPUS.fetch(section).map { |c| c.fetch('ip') } }
    spellings = CORPUS.fetch('ipv6Spellings')
    addresses += spellings.flat_map { |group| group.fetch('ips') + [group.fetch('carries')] }
    # IPAddr refuses the first spelling with a `::` on its own, and the API reads it.
    addresses += ['1.1.1.1'.b, '2606:4700:4700::1111%br-lan', 'A::B', '1:2:3:4:5:6:1.2.3.4']
    addresses += ['::1:2:3:4:5:1.2.3.4', '::1:2:3:4:5:81']

    assert_empty junk - addresses, 'a text listed as no address left the shared cases'
    (addresses - junk).each { |ip| assert_instance_of VPNDetection::Result, @client.lookup(ip), ip.inspect }
    junk.each { |ip| assert_raises(VPNDetection::Error, ip.inspect) { @client.lookup(ip) } }
    zoned = "#{BASE_URL}/2606%3A4700%3A4700%3A%3A1111%25eth0"
    assert_includes @calls, zoned, 'a zoned public address, as passed'
  end

  # Read as the address it carries, or each way of writing it is an address of its own to the cache and
  # to the bound `allow_bots` keeps.
  def test_the_spelling_ipaddr_refuses_is_the_address_it_carries
    ['::0:0:0:0:ffff:8.8.8.8', '::00:0:0:0:FFFF:8.8.8.8'].each { |ip| @client.lookup(ip) }

    assert_equal ["#{BASE_URL}/8.8.8.8"] * 2, @calls
    assert @client.lookup('::0:0:0:0:ffff:10.0.0.1').bogon?
  end
end
