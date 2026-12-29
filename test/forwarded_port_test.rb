# frozen_string_literal: true

# A visitor's address written with its port is looked up without it.

require_relative 'test_helper'
require 'vpndetection/middleware'

class ForwardedPortTest < Minitest::Test
  include TestHelper

  FORWARDED = TestHelper::CORPUS['middleware']['forwardedPort']
  SELECTORS = VPNDetection::Middleware::Selectors.new do |request|
    VPNDetection::Middleware::RequestView.new(
      header: ->(name) { request[name] },
      framework_ip: -> { request['framework'] }
    )
  end

  # Every way an address reaches the core, with the header each reads.
  WAYS = {
    'framework' => SELECTORS.default,
    'X-Forwarded-For' => SELECTORS.xff,
    'X-Real-IP' => SELECTORS.header('X-Real-IP'),
    'own' => ->(request) { request['own'] },
  }.freeze

  def setup
    Typhoeus::Config.block_connection = true
  end

  def teardown
    Typhoeus::Config.block_connection = false
    Typhoeus::Expectation.clear
  end

  def test_corpus_an_address_with_its_port_is_refused_and_asked_without_it
    FORWARDED['cases'].each do |c|
      WAYS.each do |header, selector|
        Typhoeus::Expectation.clear
        calls = stub_lookups(c['asked'] => { body: { 'ip' => c['asked'], 'is_vpn' => true } })
        lookup = core(selector).evaluate({ header => c['address'] })
        why = "#{c['name']} through #{header}"

        assert_equal FORWARDED['expect']['blocked'], lookup.blocked?, why
        assert_equal FORWARDED['expect']['requests'], calls.length, why
        assert_equal c['asked'], CGI.unescape(calls.first.delete_prefix("#{BASE_URL}/")), why
        assert_equal c['asked'], lookup.ip, why
      end
    end
  end

  def test_corpus_a_private_address_with_its_port_is_private
    private_case = FORWARDED['private']
    calls = stub_lookups({})
    warnings = []
    lookup = core(->(r) { r['own'] }, on_warn: ->(m) { warnings << m }).evaluate({ 'own' => private_case['address'] })

    assert_equal private_case['requests'], calls.length
    assert_equal private_case['warnings'], warnings.length
    assert_includes warnings.first, "address as #{private_case['names']}, which is not a public address"
    assert_equal private_case['names'], lookup.ip
  end

  def test_text_that_is_no_address_with_a_port_is_left_as_it_is
    ['45.83.91.1', '2001:4860:4860::8888', '45.83.91.1:', '45.83.91.1:123456', 'host.example:443',
     '[45.83.91.1]:443', '45.83.91.1:443:443', "45.83.91.1:443\nx", '[fe80::1%a log line]', "[#{'1:' * 200}]:443"].each do |text|
      assert_equal text, VPNDetection::Middleware.without_port(text), text[0, 60]
    end
  end

  def test_the_clients_own_lookup_still_refuses_an_address_with_a_port
    calls = stub_lookups({})
    error = assert_raises(VPNDetection::Error) { VPNDetection::Client.new.lookup('45.83.91.1:51234') }

    assert_equal :bad_request, error.kind
    assert_empty calls
  end

  private

  def core(selector, **options)
    VPNDetection::Middleware::Core.new(
      selector, client: VPNDetection::Client.new(cache: false, retries: 0),
      block_condition: FORWARDED['condition'], **options
    )
  end
end
