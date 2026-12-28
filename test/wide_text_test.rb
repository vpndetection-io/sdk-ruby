# frozen_string_literal: true

# Text in another encoding, or holding a byte that is none of it: an address, an agent, a forwarding header.

require_relative 'test_helper'
require 'vpndetection/middleware'

class WideTextTest < Minitest::Test
  include TestHelper

  IP = '45.83.91.1'

  def teardown
    Typhoeus::Expectation.clear
  end

  def test_a_utf16_address_is_no_address_in_a_batch_and_no_bogon
    stub_lookups(IP => { body: { 'ip' => IP, 'is_vpn' => true } })
    wide = IP.encode('UTF-16LE')

    answers = VPNDetection::Client.new(retries: 0).lookup_batch([wide, IP])

    assert_equal :bad_request, answers[wide].kind
    assert_equal true, answers[IP].is_vpn
    assert_equal false, VPNDetection.bogon?('10.0.0.1'.encode('UTF-16LE'))
  end

  def test_one_lookup_sends_an_agent_in_another_encoding_as_utf8
    sent = []
    Typhoeus.stub(%r{\A#{Regexp.escape(BASE_URL)}/}).and_return do |request|
      sent << request.options[:params].transform_keys(&:to_s)['user_agent']
      json_response(200, { 'ip' => IP, 'is_vpn' => true })
    end
    client = VPNDetection::Client.new(cache: false, retries: 0)
    agent = "Caf\u00e9Bot/1.0"

    client.lookup(IP, user_agent: agent.encode('UTF-16LE'))
    client.lookup(IP, user_agent: agent.encode('ISO-8859-1'))
    client.my_ip(user_agent: agent.encode('UTF-16LE'))

    assert_equal [agent] * 3, sent
    assert_equal [Encoding::UTF_8] * 3, sent.map(&:encoding)
  end

  # Rack hands a header over as bytes, and a server that tags it UTF-8 raised out of the request.
  def test_the_header_selectors_read_a_header_holding_a_bad_byte_or_another_encoding
    selectors = VPNDetection::Middleware::Selectors.new do |request|
      VPNDetection::Middleware::RequestView.new(header: ->(name) { request[name] }, framework_ip: -> { '9.9.9.9' })
    end
    broken = "8.8.8.\xff".dup.force_encoding(Encoding::UTF_8)
    request = { 'X-Forwarded-For' => "#{IP}, ".dup << broken.b, 'X-Real-IP' => broken }

    assert_equal IP, selectors.xff.call(request)
    assert_equal "8.8.8.\uFFFD", selectors.xff(1).call(request)
    assert_equal "8.8.8.\uFFFD", selectors.header('X-Real-IP').call(request)

    wide = { 'X-Forwarded-For' => "#{IP}, 1.1.1.1".encode('UTF-16LE'), 'X-Real-IP' => IP.encode('UTF-16LE') }
    assert_equal IP, selectors.xff.call(wide)
    assert_equal IP, selectors.header('X-Real-IP').call(wide)
  end
end
