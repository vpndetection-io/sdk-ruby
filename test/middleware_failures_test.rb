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
      if c['status'] == 404
        not_found_line(fate)
      elsif log['level'] == 'error'
        "a lookup raised #{log['names']}: the API refused this API key, so requests are not being checked. " \
          "This one was #{fate}, with nothing attached. Set an api_key that works (logged at most once a minute)."
      else
        "a lookup raised #{log['names']}, so this request was #{fate} without being checked (logged at most " \
          'once a minute).'
      end
    assert_equal expected, said.last, why
    refute_includes said.last, c['body'].values.first.to_s, why
  end

  def not_found_line(fate)
    'a lookup raised bad_request with status 404, which the API never answers an address with: check base_url, ' \
      "since requests are not being checked. This one was #{fate}, with nothing attached (logged at most once " \
      'a minute).'
  end

  # A base URL that names no lookup API: every lookup is a 404, so nobody is checked. No other
  # `bad_request` is said.
  def test_a_404_says_to_check_the_base_url_once_a_minute_and_no_other_bad_request_is_said
    now = 1000.0
    subject = core(client: VPNDetection::Client.new(cache: false, retries: 0))
    on_clock(subject, -> { now })
    stub_lookups(PUBLIC_IP => { status: 404, body: { 'error' => 'no route here' } })

    3.times { assert_nil subject.evaluate(request).result }
    now += 61
    subject.evaluate(request)

    assert_equal [not_found_line('let through')] * 2, @errors
    assert_empty @warnings

    @errors.clear
    [400, 402, 405, 414].each do |status|
      now += 61
      Typhoeus::Expectation.clear
      stub_lookups(PUBLIC_IP => { status: status, body: { 'error' => 'no' } })
      subject.evaluate(request)
    end
    assert_empty @errors + @warnings
  end

  # The zone goes out in the path, so a visitor writing one can draw a gateway's 404.
  def test_a_404_for_a_zoned_address_says_nothing
    zoned = '2606:4700:4700::1111%..'
    subject = core(client: VPNDetection::Client.new(cache: false, retries: 0))
    calls = stub_lookups(zoned => { status: 404, body: { 'error' => 'no route here' } })

    lookup = subject.evaluate(Req.new(zoned, nil))

    assert_equal 404, lookup.error.status
    assert_equal 1, calls.length
    assert_empty @errors + @warnings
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

  # End to end over a socket: an agent this long makes a URL a server refuses,
  # and the lookup then failed, so the request passed a condition that refuses it.
  def test_corpus_a_long_agent_is_cut_to_what_the_api_reads
    long = MIDDLEWARE.fetch('longAgent')
    long['agents'].each do |spec|
      agent = spec['prefix'] + (spec['repeat'] * spec['times'])
      [agent, agent.b].each do |sent_as|
        requests = []
        server = TestServer.new(delay: 0) do |path, _body|
          requests << path
          if path.bytesize > 8192
            [414, '{"error":"URI too long"}']
          else
            [200, JSON.generate({ 'ip' => long['ip'], 'is_vpn' => true })]
          end
        end
        subject = core(api_key: API_KEY, base_url: server.base_url, allow_bots: true,
                       block_condition: long['condition'], ip_selector: ->(_r) { long['ip'] })
        lookup = subject.evaluate(request(sent_as))
        server.stop

        why = "#{spec['repeat'].inspect} #{sent_as.encoding}"
        assert_equal long['expect']['blocked'], lookup.blocked?, "#{why}: #{lookup.error&.message}"
        assert_equal long['expect']['requests'], requests.length, why
        query = URI.decode_www_form(URI.parse(requests.first).query, Encoding::BINARY).to_h
        assert_equal agent.b.byteslice(0, spec['sentBytes']), query['user_agent'].b, why
      end
    end
  end

  def test_an_agent_is_cut_between_characters_and_a_short_one_is_left_alone
    cut = ->(agent) { VPNDetection::Middleware.cut_agent(agent) }
    short = 'x' * 1024
    assert_same short, cut.call(short)
    assert_equal 'x' * 1024, cut.call('x' * 1025)
    assert_equal 'x' * 1023, cut.call(('x' * 1023) + "\u20ac")
    assert_equal 'x' * 1021, cut.call(('x' * 1021) + "\u{1F600}")
    assert_equal ('x' * 1020) + "\u{1F600}", cut.call(('x' * 1020) + "\u{1F600}y")
    assert_predicate cut.call(('x' * 1023) + "\u20ac"), :valid_encoding?
  end

  # The part past the cut is not sent, so it names no crawler either.
  def test_a_crawler_named_only_past_the_cut_sends_no_agent
    calls = []
    Typhoeus.stub(%r{\A#{Regexp.escape(BASE_URL)}/}).and_return do |req|
      calls << (req.options[:params] || {}).transform_keys(&:to_s)['user_agent']
      json_response(200, { 'ip' => PUBLIC_IP, 'is_vpn' => false })
    end
    subject = core(api_key: API_KEY, allow_bots: true)
    subject.evaluate(request(('x' * 1024) + ' Googlebot/2.1'))

    assert_equal [nil], calls
  end

  def test_a_misspelled_bound_operator_is_reported_by_its_path
    c = MIDDLEWARE['conditions'].find { |entry| entry['name'] == 'misspelled-bound-operator' }
    stub_lookups(c['body']['ip'] => { body: c['body'] })
    subject = core(client: VPNDetection::Client.new(cache: false), block_condition: c['condition'],
                   ip_selector: ->(_r) { c['body']['ip'] })

    2.times { refute_predicate subject.evaluate(request), :blocked? }

    assert_equal 1, @warnings.length, @warnings.inspect
    assert_includes @warnings.first, 'resproxy.hits.gtee'
  end

  def test_a_list_of_alternatives_inside_an_object_reports_each_missing_term
    result = VPNDetection::Result.new({ 'ip' => PUBLIC_IP, 'vpn' => { 'provider' => 'x' } })
    condition = { vpn: [{ confidence: 'high' }, { confidence: 'medium' }, { provider: 'x' }] }

    assert_equal ['vpn.confidence'], VPNDetection::Middleware::Condition.missing_members(condition, result)
    assert_empty VPNDetection::Middleware::Condition.missing_members({ vpn: { provider: %w[x y] } }, result)
  end

  # A number, a string or a flag holds no members; an empty object and a list do.
  def test_a_condition_nested_inside_a_value_reports_each_term_and_a_list_or_empty_object_none
    body = { 'ip' => PUBLIC_IP, 'vpn' => {}, 'web' => [], 'hostname' => 'a.example.test', 'is_tor' => false,
             'resproxy' => { 'hits' => 7 } }
    result = VPNDetection::Result.new(body)
    missing = lambda do |condition|
      VPNDetection::Middleware::Condition.missing_members(condition, result).sort
    end

    assert_equal ['hostname.gtee'], missing.call({ hostname: { gtee: 'x' } })
    assert_equal ['is_tor.gtee'], missing.call({ is_tor: { gtee: 1 } })
    assert_equal ['resproxy.hits.gte', 'resproxy.hits.gtee'], missing.call({ resproxy: { hits: { gte: 1, gtee: 2 } } })
    assert_empty missing.call({ vpn: { provider: 'x' } })
    assert_empty missing.call({ web: { port: 443 } })
    assert_empty missing.call({ resproxy: { hits: { gte: 1 } } })
  end
end
