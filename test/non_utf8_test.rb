# frozen_string_literal: true

# An address or a User-Agent holding a byte that is no UTF-8: it fails on its
# own, never a whole batch and never with a raw error.

require_relative 'test_helper'
require 'vpndetection/middleware'

class NonUtf8Test < Minitest::Test
  include TestHelper

  PUBLIC_IP = '45.83.91.1'
  API_KEY = 'k_utf8'
  BROKEN = "8.8.8.\xff"
  BROKEN_ZONE = "2001:db9::1%\xff"

  def setup
    Typhoeus::Expectation.clear
    Typhoeus::Config.block_connection = true
  end

  def teardown
    Typhoeus::Config.block_connection = false
    Typhoeus::Expectation.clear
  end

  def batch_origin
    bodies = []
    Typhoeus.stub("#{BASE_URL}/batch").and_return do |request|
      bodies << JSON.parse(request.options[:body])
      results = bodies.last['ips'].to_h { |ip| [ip, { 'ip' => ip, 'is_vpn' => false }] }
      json_response(200, { 'results' => results, 'errors' => {} })
    end
    bodies
  end

  def test_a_batch_sends_an_agent_with_a_bad_byte_replaced_and_answers_every_address
    [+"Googlebot \xff", "Googlebot \xff".b].each do |agent|
      Typhoeus::Expectation.clear
      bodies = batch_origin
      answers = VPNDetection::Client.new(cache: false, retries: 0)
                                    .lookup_batch([PUBLIC_IP, '1.1.1.1'], user_agents: { PUBLIC_IP => agent })

      assert_equal [PUBLIC_IP, '1.1.1.1'], answers.keys
      assert(answers.values.all? { |a| a.is_a?(VPNDetection::Result) }, answers.inspect)
      assert_equal({ PUBLIC_IP => "Googlebot \uFFFD" }, bodies.first['user_agents'], agent.encoding.to_s)
    end
  end

  def test_a_batch_converts_an_agent_in_another_encoding
    [Encoding::UTF_16LE, Encoding::ISO_8859_1].each do |encoding|
      Typhoeus::Expectation.clear
      bodies = batch_origin
      VPNDetection::Client.new(cache: false, retries: 0)
                          .lookup_batch([PUBLIC_IP], user_agents: { PUBLIC_IP => "Googlebot \u00E9".encode(encoding) })

      assert_equal({ PUBLIC_IP => "Googlebot \u00E9" }, bodies.first['user_agents'], encoding.name)
    end
  end

  # A string tagged US-ASCII or UTF-7 holding UTF-8 text keeps it, and never fails the batch.
  def test_a_batch_reads_an_agent_it_cannot_convert_as_utf8
    %w[US-ASCII UTF-7].each do |encoding|
      Typhoeus::Expectation.clear
      bodies = batch_origin
      agent = "Googlebot \u00E9".b.force_encoding(encoding)
      VPNDetection::Client.new(cache: false, retries: 0).lookup_batch([PUBLIC_IP], user_agents: { PUBLIC_IP => agent })

      assert_equal({ PUBLIC_IP => "Googlebot \u00E9" }, bodies.first['user_agents'], encoding)
    end
  end

  def test_an_address_that_is_no_utf8_is_its_own_bad_request
    [BROKEN, BROKEN.b, BROKEN_ZONE].each do |ip|
      Typhoeus::Expectation.clear
      bodies = batch_origin
      client = VPNDetection::Client.new(cache: false, retries: 0)
      answers = client.lookup_batch([ip, PUBLIC_IP])

      assert_equal :bad_request, answers[ip].kind, ip.inspect
      assert_instance_of VPNDetection::Result, answers[PUBLIC_IP]
      assert_equal [PUBLIC_IP], bodies.first['ips'], ip.inspect
      next if ip.encoding == Encoding::BINARY

      calls = stub_lookups({})
      error = assert_raises(VPNDetection::Error, ip.inspect) { client.lookup(ip) }
      assert_equal :bad_request, error.kind
      # A zoned public address is sent as passed, whatever its zone holds.
      assert_empty calls, ip.inspect unless ip == BROKEN_ZONE
      refute client.bogon?(ip)
    end
  end

  def test_the_middleware_fails_open_on_an_address_that_is_no_utf8
    selectors = VPNDetection::Middleware::Selectors.new do |request|
      VPNDetection::Middleware::RequestView.new(header: ->(_n) {}, framework_ip: -> { request })
    end
    calls = stub_lookups({})
    core = VPNDetection::Middleware::Core.new(selectors.default, api_key: API_KEY, allow_bots: true,
                                                                  block_condition: { is_vpn: true },
                                                                  on_warn: ->(_m) {})
    lookup = core.evaluate(BROKEN)

    refute_predicate lookup, :blocked?
    assert_equal :bad_request, lookup.error.kind
    assert_empty calls, 'no address once the bad byte is replaced, so nothing is sent'
  end

  # A UTF-16 string is valid and still raised Encoding::CompatibilityError.
  def test_the_middleware_reads_an_address_in_another_encoding
    stub_lookups(PUBLIC_IP => { body: { 'ip' => PUBLIC_IP, 'is_vpn' => true } })
    [Encoding::UTF_16LE, Encoding::UTF_16].each do |encoding|
      core = VPNDetection::Middleware::Core.new(->(_r) { PUBLIC_IP.encode(encoding) }, api_key: API_KEY,
                                                                                      block_condition: { is_vpn: true })

      assert_predicate core.evaluate(Object.new), :blocked?, encoding.name
    end
  end
end
