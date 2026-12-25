# frozen_string_literal: true

require_relative 'test_helper'
require 'vpndetection/middleware'

# A key past its quota gets a 429 `quota_exceeded` with no Retry-After and no answer. The middleware core logs
# every `quota_exceeded` as it logs a capped answer: error level, naming it, at most once a minute per
# middleware, the limiter shared. The corpus's `quotaSpent` is the twin of its `capped`.
class QuotaLogTest < Minitest::Test
  include TestHelper

  SPENT = TestHelper::CORPUS['middleware']['quotaSpent']
  CAPPED = TestHelper::CORPUS['middleware']['capped']
  CAPPED_IP = CAPPED['body']['ip']
  PUBLIC_IP = '45.83.91.1'

  Req = Struct.new(:ip)

  def setup
    @served = Hash.new { |_, _| [SPENT['status'], JSON.generate(SPENT['body']), SPENT['headers']] }
    @served[CAPPED_IP] = [200, JSON.generate(CAPPED['body']), {}]
    @server = TestServer.new(delay: 0) { |path, _body| @served[path[1..]] }
    @base_url = @server.base_url
    @log = StringIO.new
    @now = 1000.0
  end

  def teardown
    @server&.stop
  end

  # The middleware's own request path: a real client on a real socket, so the 429 is served rather than stubbed.
  def core(**options)
    core = VPNDetection::Middleware::Core.new(
      ->(request) { request.ip }, block_condition: SPENT['condition'], logger: Logger.new(@log),
      client: VPNDetection::Client.new(base_url: @base_url, retries: 0, cache: false), **options
    )
    core.instance_variable_set(:@clock, -> { @now })
    core
  end

  def test_the_corpus_serves_a_429_with_no_retry_after_and_no_answer
    assert_equal 429, SPENT['status']
    assert_empty SPENT['headers']
    assert_kind_of String, SPENT['body']['error']
    refute SPENT['body'].key?('cap_reached')
    assert_equal CAPPED['expect'], SPENT['expect']
  end

  def test_a_spent_quota_fails_open_attaches_nothing_and_is_logged_once_a_minute
    middleware = core
    lookup = middleware.evaluate(Req.new(PUBLIC_IP))

    assert_equal SPENT['expect']['failOpen']['passes'], !lookup.blocked?
    assert_equal SPENT['expect']['failOpen']['attached'], !lookup.result.nil?
    assert_equal :quota_exceeded, lookup.error.kind
    assert_nil lookup.error.result, 'a spent quota carries no answer'
    assert_nil lookup.error.retry_after_seconds
    assert_equal PUBLIC_IP, lookup.ip

    entries = @log.string.lines
    assert_equal 1, entries.length
    assert_match(/\bERROR\b/, entries.first)
    assert_includes entries.first, SPENT['expect']['log']['names']
    assert_includes entries.first, 'each request is let through with no answer attached'

    # Within the minute, however many requests are refused, nothing more is logged, and each still reaches the origin.
    @now += SPENT['expect']['log']['atMostPerSeconds'] - 1
    3.times { refute middleware.evaluate(Req.new(PUBLIC_IP)).blocked? }
    assert_equal 1, @log.string.lines.length
    assert_equal 4, @server.paths.length, 'every request was refused by the origin, not skipped'
    @now += 1
    middleware.evaluate(Req.new(PUBLIC_IP))
    assert_equal 2, @log.string.lines.length, 'a minute on, the next one logs again'
  end

  def test_a_spent_quota_is_refused_under_fail_closed_and_still_logged
    lookup = core(fail_closed: true).evaluate(Req.new(PUBLIC_IP))

    assert_equal !SPENT['expect']['failClosed']['passes'], lookup.blocked?
    assert_nil lookup.result
    assert_equal 1, @log.string.lines.length
    assert_includes @log.string, 'each request is refused with no answer attached'
  end

  # One limiter for both: a capped answer and a spent quota within a minute of each other log once.
  def test_a_capped_answer_and_a_spent_quota_share_the_limiter
    middleware = core
    capped = middleware.evaluate(Req.new(CAPPED_IP))
    assert_equal :quota_exceeded, capped.error.kind
    refute_nil capped.error.result, 'the capped answer carries itself'
    spent = middleware.evaluate(Req.new(PUBLIC_IP))
    assert_nil spent.error.result

    assert_equal 1, @log.string.lines.length, 'two kinds, one minute, one line'
    @now += 60
    middleware.evaluate(Req.new(PUBLIC_IP))
    assert_equal 2, @log.string.lines.length
    middleware.evaluate(Req.new(CAPPED_IP))
    assert_equal 2, @log.string.lines.length, 'the capped one is held back by the spent one'
  end

  # A failure that passes by itself is warned of, never logged as an error: a 500, a rate limit and an
  # unreachable origin.
  def test_a_failure_that_passes_is_warned_of_and_logs_no_error
    {
      'a 500' => [500, JSON.generate('error' => 'lookup failed'), {}],
      'a rate limit' => [429, JSON.generate('error' => 'slow down'), { 'Retry-After' => '1' }],
    }.each do |name, response|
      @served['9.9.9.9'] = response
      warnings = []
      lookup = core(on_warn: ->(m) { warnings << m }).evaluate(Req.new('9.9.9.9'))

      assert_equal 1, warnings.length, name
      refute_equal :quota_exceeded, lookup.error.kind, name
      assert_nil lookup.result, name
      assert_empty @log.string, "#{name} logs nothing"
    end

    @server.stop
    lookup = core(on_warn: ->(_m) {}).evaluate(Req.new('9.9.9.9'))
    assert_equal :network, lookup.error.kind
    assert_empty @log.string, 'an unreachable origin logs nothing'
  end

  def test_a_request_the_quota_did_not_refuse_logs_nothing
    @served[PUBLIC_IP] = [200, JSON.generate('ip' => PUBLIC_IP, 'is_vpn' => true), {}]
    lookup = core.evaluate(Req.new(PUBLIC_IP))

    assert lookup.blocked?
    assert_empty @log.string
  end

  # A middleware given no logger writes to standard error, where a site's log collector reads it.
  def test_the_default_logger_is_standard_error
    middleware = VPNDetection::Middleware::Core.new(
      ->(request) { request.ip }, client: VPNDetection::Client.new(base_url: @base_url, retries: 0)
    )
    _, err = capture_io { middleware.evaluate(Req.new(PUBLIC_IP)) }

    assert_match(/\bERROR\b.*quota_exceeded/, err)
  end
end
