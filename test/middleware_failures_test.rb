# frozen_string_literal: true

# What the middleware says when a lookup fails or no key is set, and what it
# does with an agent too long for a URL, driven by the shared corpus.

require 'cgi'
require 'uri'

require_relative 'test_helper'
require 'vpndetection/middleware'

class MiddlewareFailuresTest < Minitest::Test
  include TestHelper

  MIDDLEWARE = TestHelper::CORPUS['middleware']
  FAILED = MIDDLEWARE.fetch('failedLookups')
  PUBLIC_IP = '146.70.116.130'
  API_KEY = 'k_failures'
  Req = Struct.new(:ip, :agent) do
    def user_agent = agent
  end
  SELECTORS = VPNDetection::Middleware::Selectors.new do |request|
    VPNDetection::Middleware::RequestView.new(header: ->(_name) {}, framework_ip: -> { request.ip })
  end

  # The `logger:` a spent quota and a refused key go to.
  Errors = Struct.new(:lines) do
    def error(message) = lines << message
  end

  def setup
    Typhoeus::Expectation.clear
    @errors = []
    @warnings = []
  end

  def teardown
    Typhoeus::Expectation.clear
  end

  def core(**options)
    VPNDetection::Middleware::Core.new(
      SELECTORS.default, logger: Errors.new(@errors), on_warn: ->(m) { @warnings << m }, **options
    )
  end

  def request(agent = nil)
    Req.new(PUBLIC_IP, agent)
  end

  # The middleware's clocks read `clock`.
  def on_clock(subject, clock)
    subject.instance_variable_set(:@clock, clock)
  end

  def serving(c)
    stub_lookups(PUBLIC_IP => { status: c['status'], body: c['body'], headers: c['headers'] })
    VPNDetection::Client.new(cache: false, retries: 0)
  end

  def test_corpus_a_failed_lookup_is_said_once_a_minute_and_the_request_let_through_or_refused
    FAILED['cases'].each do |c|
      [false, true].each do |closed|
        @errors = []
        @warnings = []
        Typhoeus::Expectation.clear
        now = 1000.0
        subject = core(client: serving(c), block_condition: FAILED['condition'], fail_closed: closed)
        on_clock(subject, -> { now })
        why = "#{c['name']}, fail_closed #{closed}"

        3.times do
          lookup = subject.evaluate(request)
          assert_equal closed, lookup.blocked?, why
          assert_nil lookup.result, why
        end
        assert_lines(c, closed, 1, why)

        now += 59
        subject.evaluate(request)
        assert_lines(c, closed, 1, why)

        now += 2
        subject.evaluate(request)
        assert_lines(c, closed, 2, why)
      end
    end
  end

  def assert_lines(c, closed, count, why)
    log = c['log']
    if log.nil?
      assert_empty @errors, why
      assert_empty @warnings, why
      return
    end

    said, unsaid = log['level'] == 'error' ? [@errors, @warnings] : [@warnings, @errors]
    assert_equal count, said.length, "#{why}: #{said.inspect}"
    assert_empty unsaid, why
    fate = closed ? 'refused' : 'let through'
    expected =
      if log['level'] == 'error'
        "a lookup raised #{log['names']}: the API refused this API key, so requests are not being checked. " \
          "This one was #{fate}, with nothing attached. Set an api_key that works (logged at most once a minute)."
      else
        "a lookup raised #{log['names']}, so this request was #{fate} without being checked (logged at most " \
          'once a minute).'
      end
    assert_equal expected, said.last, why
    refute_includes said.last, c['body'].values.first.to_s, why
  end

  # A spent quota keeps its line and its clock; a refused key and a passing
  # failure each have their own, so none hides another.
  def test_each_kind_of_line_keeps_its_own_clock
    responses = [
      { status: 401, body: { 'error' => 'unknown API key' } },
      { status: 503, body: { 'rc' => 'UNAVAILABLE' } },
      { status: 429, body: { 'rc' => 'QUOTA_EXCEEDED' } },
    ]
    subject = core(client: VPNDetection::Client.new(cache: false, retries: 0))
    responses.each do |route|
      Typhoeus::Expectation.clear
      stub_lookups(PUBLIC_IP => route)
      subject.evaluate(request)
    end

    assert_equal 2, @errors.length, @errors.inspect
    assert_match(/unauthorized/, @errors.first)
    assert_match(/quota_exceeded/, @errors.last)
    assert_equal 1, @warnings.length, @warnings.inspect
    assert_match(/server_error/, @warnings.first)
  end

  def test_a_failed_lookup_goes_to_stderr_without_the_options
    stub_lookups(PUBLIC_IP => { status: 401, body: { 'error' => 'unknown API key' } })
    subject = VPNDetection::Middleware::Core.new(SELECTORS.default, client: VPNDetection::Client.new(retries: 0))

    _, err = capture_io { 2.times { subject.evaluate(request) } }

    assert_equal 1, err.lines.length, err
    assert_match(/ERROR -- vpndetection: a lookup raised unauthorized:/, err)
  end

  def test_corpus_a_middleware_given_no_key_says_so_once_when_built
    expect = MIDDLEWARE.fetch('noKey')
    expect['keys'].each do |key|
      @warnings = []
      built = core(api_key: key)
      assert_equal expect['warnings'], @warnings.length, "#{key.inspect}: #{@warnings.inspect}"
      assert_includes @warnings.first, expect['names'], key.inspect
      assert_includes @warnings.first, 'block_condition may never match. Set api_key', key.inspect
      assert_includes @warnings.first, 'https://app.vpndetection.io', key.inspect
      assert_empty @errors
      refute_nil built
    end
    @warnings = []
    core(api_key: API_KEY)
    core(client: VPNDetection::Client.new)
    core(client: VPNDetection::Client.new, api_key: nil)
    assert_empty @warnings, 'a key, or a client of the caller\'s, is warned of nowhere'
  end
end
