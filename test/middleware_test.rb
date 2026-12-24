# frozen_string_literal: true

require_relative 'test_helper'
require 'vpndetection/middleware'

# The middleware half of the shared conformance corpus, plus the Ruby-specific
# parts of it.
#
# The corpus needs no translation here at all: this SDK's Result is backed by
# the raw wire hash, so `{ 'is_vpn' => true, 'vpn' => { 'provider' => ... } }`
# is both what the corpus holds and what a caller writes. Symbol keys work too.
class MiddlewareTest < Minitest::Test
  include TestHelper

  PUBLIC_IP = '45.83.91.1'
  ASN = { 'asn' => 9009, 'name' => 'M247 Europe SRL', 'domain' => 'm247global.com', 'type' => 'hosting',
          'prefix' => '146.70.116.0/24', 'country' => 'US', 'rpki_status' => 'valid' }.freeze
  MIDDLEWARE = TestHelper::CORPUS['middleware']

  # The least a framework can offer, so the core is exercised without one.
  Req = Struct.new(:headers, :ip) do
    def initialize(headers = {}, ip = PUBLIC_IP)
      super(headers.transform_keys { |k| k.to_s.downcase }, ip)
    end
  end

  SELECTORS = VPNDetection::Middleware::Selectors.new do |request|
    VPNDetection::Middleware::RequestView.new(
      header: ->(name) { request.headers[name.downcase] },
      framework_ip: -> { request.ip }
    )
  end

  def setup
    Typhoeus::Expectation.clear
  end

  def teardown
    Typhoeus::Expectation.clear
  end

  def core(**options)
    VPNDetection::Middleware::Core.new(SELECTORS.default, **options)
  end

  def serving(body, status: 200)
    ip = body['ip'] || PUBLIC_IP
    calls = stub_lookups(ip => { status: status, body: body })
    [VPNDetection::Client.new(cache: false, retries: 0), calls]
  end

  def test_corpus_conditions
    MIDDLEWARE['conditions'].each do |c|
      why = "#{c['name']}: #{c['why']}"
      result = if c['bogon']
                 VPNDetection::Bogon.result(c['bogon'])
               else
                 client, = serving(c['body'])
                 client.lookup(c['body']['ip'])
               end

      assert_equal c['expect']['blocked'],
                   VPNDetection::Middleware::Condition.matches?(c['condition'], result), why
      assert_equal c['expect']['missing'].sort,
                   VPNDetection::Middleware::Condition.missing_members(c['condition'], result).sort,
                   why
      Typhoeus::Expectation.clear
    end
  end

  def test_corpus_refuses_a_condition_that_constrains_nothing
    MIDDLEWARE['invalidConditions'].each do |c|
      error = assert_raises(ArgumentError, "#{c['name']}: #{c['why']}") do
        core(block_condition: c['condition'])
      end
      assert_match(/constrains nothing/, error.message)
    end
  end

  def test_enriches_without_blocking_when_no_condition_is_configured
    client, = serving({ 'ip' => PUBLIC_IP, 'is_vpn' => true })
    lookup = core(client: client, ip_selector: ->(_r) { PUBLIC_IP }).evaluate(Req.new)

    refute lookup.blocked?
    assert lookup.result.vpn?
    assert_equal PUBLIC_IP, lookup.ip
  end

  def test_skip_claims_the_request_and_costs_no_lookup
    client, calls = serving({ 'ip' => PUBLIC_IP, 'is_vpn' => true })
    assert_nil core(client: client, skip: ->(_r) { true }).evaluate(Req.new)
    assert_empty calls
  end

  def test_fails_open_on_a_lookup_error_and_closed_only_when_asked
    client, = serving({ 'ip' => PUBLIC_IP, 'error' => 'boom' }, status: 500)
    opened = core(client: client, ip_selector: ->(_r) { PUBLIC_IP },
                  block_condition: { 'is_vpn' => true })
    lookup = opened.evaluate(Req.new)

    refute lookup.blocked?
    assert_kind_of VPNDetection::Error, lookup.error
    assert_nil lookup.result

    closed = core(client: client, ip_selector: ->(_r) { PUBLIC_IP },
                  block_condition: { 'is_vpn' => true }, fail_closed: true)
    assert closed.evaluate(Req.new).blocked?
  end

  # A capped answer is a failed lookup: the client raised quota_exceeded for it, so nothing is attached
  # and no condition is evaluated (the one here WOULD match the capped body), the request passes unless
  # failClosed refuses it, and each capped request after the first logs nothing for a minute.
  def test_corpus_a_capped_lookup_is_a_failed_lookup_logged_at_error_once_a_minute
    c = MIDDLEWARE['capped']
    ip = c['body']['ip']
    would_match = { 'location' => { 'country' => c['body']['location']['country'] } }
    assert VPNDetection::Middleware::Condition.matches?(would_match, VPNDetection::Result.new(c['body']))
    serving(c['body'])
    client = VPNDetection::Client.new(retries: 0) # cached, so each repeat is a hit that raises again
    log = StringIO.new
    warnings = []
    opened = core(client: client, ip_selector: ->(_r) { ip }, block_condition: would_match,
                  logger: Logger.new(log), on_warn: ->(m) { warnings << m })
    now = 1000.0
    opened.instance_variable_set(:@clock, -> { now })

    lookup = opened.evaluate(Req.new)
    assert_equal c['expect']['failOpen']['passes'], !lookup.blocked?
    assert_equal c['expect']['failOpen']['attached'], !lookup.result.nil?
    assert_equal :quota_exceeded, lookup.error.kind
    assert_equal ip, lookup.error.result.ip
    assert_empty warnings, 'no condition was evaluated, so no plan gap is reported'

    entries = log.string.lines
    assert_equal 1, entries.length
    assert_match(/\bERROR\b/, entries.first)
    assert_includes entries.first, c['expect']['log']['names']

    # Within the minute, however many requests are capped, nothing more is logged.
    now += c['expect']['log']['atMostPerSeconds'] - 1
    3.times { refute opened.evaluate(Req.new).blocked? }
    assert_equal 1, log.string.lines.length
    now += 1
    opened.evaluate(Req.new)
    assert_equal 2, log.string.lines.length, 'a minute on, the next one logs again'

    closed = core(client: client, ip_selector: ->(_r) { ip }, block_condition: would_match,
                  fail_closed: true, logger: Logger.new(StringIO.new))
    assert_equal c['expect']['failClosed']['passes'], !closed.evaluate(Req.new).blocked?
  end

  def test_a_request_that_is_not_capped_logs_nothing_and_the_default_logger_is_standard_error
    log = StringIO.new
    client, = serving({ 'ip' => PUBLIC_IP, 'is_vpn' => true, 'cap_reached' => false })
    lookup = core(client: client, ip_selector: ->(_r) { PUBLIC_IP }, block_condition: { 'is_vpn' => true },
                  logger: Logger.new(log)).evaluate(Req.new)

    assert lookup.blocked?
    assert_empty log.string, 'an uncapped request logs nothing'

    capped = MIDDLEWARE['capped']['body']
    serving(capped)
    _, err = capture_io do
      core(client: VPNDetection::Client.new(retries: 0), ip_selector: ->(_r) { capped['ip'] }).evaluate(Req.new)
    end
    assert_match(/\bERROR\b.*quota_exceeded/, err)
  end

  # A spent keyless quota is a quota_exceeded too, with no answer, and is logged as any spent quota is
  # (test/quota_log_test.rb holds the rest).
  def test_a_spent_keyless_quota_is_logged_as_any_spent_quota_is
    log = StringIO.new
    client, = serving({ 'ip' => PUBLIC_IP, 'error' => 'spent' }, status: 429)
    lookup = core(client: client, ip_selector: ->(_r) { PUBLIC_IP }, logger: Logger.new(log)).evaluate(Req.new)

    assert_equal :quota_exceeded, lookup.error.kind
    assert_nil lookup.error.result
    assert_equal 1, log.string.lines.length
    assert_includes log.string, 'quota_exceeded'
  end

  def test_a_private_client_address_warns_once_and_never_reaches_the_network
    client, calls = serving({ 'ip' => '10.0.0.7', 'is_vpn' => true })
    warnings = []
    subject = core(client: client, block_condition: { 'is_vpn' => true },
                   on_warn: ->(m) { warnings << m })

    2.times do
      lookup = subject.evaluate(Req.new({}, '10.0.0.7'))
      refute lookup.blocked?
      assert lookup.result.bogon?
    end

    assert_empty calls
    assert_equal 1, warnings.length, 'a per-request warning is an outage of its own'
    assert_match(/not a public address/, warnings.first)
  end

  # A header a visitor writes can name a different private address on every request.
  def test_corpus_a_non_public_client_address_is_warned_of_once_whatever_the_address
    c = MIDDLEWARE['bogonWarning']
    client, calls = serving({ 'ip' => PUBLIC_IP, 'is_vpn' => false })
    warnings = []
    subject = core(client: client, ip_selector: SELECTORS.header('CF-Connecting-IP'),
                   block_condition: { 'is_hosting' => true }, on_warn: ->(m) { warnings << m })

    c['ips'].each do |ip|
      assert subject.evaluate(Req.new({ 'CF-Connecting-IP' => ip })).result.bogon?, ip
    end

    assert_equal c['warnings'], warnings.length, c['why']
    assert_includes warnings.first, c['ips'].first
    assert_empty calls

    subject.evaluate(Req.new({ 'CF-Connecting-IP' => PUBLIC_IP }))

    assert_equal c['warnings'] + 1, warnings.length, 'a warning of another kind still comes out'
    assert_match(/names is_hosting/, warnings.last)
  end

  # A zone may hold any text, of any length, and a visitor may have written it into a header: the
  # warning names the address alone, and the answer keeps the text the selector read.
  def test_the_address_a_warning_names_carries_none_of_its_zone
    {
      "fe80::1%\e[2J forged log text" => 'fe80::1',
      "[fe80::1%\r\nforged log text]" => '[fe80::1]',
      "::ffff:10.0.0.1%#{'forged' * 2000}" => '::ffff:10.0.0.1',
    }.each do |text, named|
      warnings = []
      lookup = core(api_key: 'k_zone', ip_selector: ->(_r) { text }, on_warn: ->(m) { warnings << m }).evaluate(Req.new)

      assert_includes warnings.first, "resolved the client address as #{named}, which is not a public address"
      refute_match(/forged|\[2J|%|[[:cntrl:]]/, warnings.first)
      assert_equal text, lookup.ip
      assert_equal text, lookup.result.ip
    end
  end

  def test_a_missing_member_warns_once_or_raises_on_request
    client, = serving({ 'ip' => PUBLIC_IP, 'is_vpn' => true })
    warnings = []
    warned = core(client: client, ip_selector: ->(_r) { PUBLIC_IP },
                  block_condition: { 'is_hosting' => true }, on_warn: ->(m) { warnings << m })
    2.times { warned.evaluate(Req.new) }

    assert_equal 1, warnings.length
    assert_match(/is_hosting/, warnings.first)

    strict = core(client: client, ip_selector: ->(_r) { PUBLIC_IP },
                  block_condition: { 'is_hosting' => true }, on_missing_field: :raise)
    error = assert_raises(ArgumentError) { strict.evaluate(Req.new) }
    assert_match(/does not include/, error.message)
  end

  # The members the free plan leaves out, which the spec stopped requiring in 2026.11.26: a
  # condition on one never matches and is reported by its path, never read as a value, and
  # the cached answer says the same as the first.
  def test_a_condition_on_the_as_type_or_is_bot_under_an_answer_without_them_is_reported_by_its_path
    keyless = { 'ip' => PUBLIC_IP, 'is_vpn' => true, 'asn' => ASN.except('type') }
    { { 'asn' => { 'type' => 'hosting' } } => 'asn.type', { 'is_bot' => true } => 'is_bot',
      { asn: { type: %w[hosting isp] } } => 'asn.type' }.each do |condition, path|
      serving(keyless)
      client = VPNDetection::Client.new(retries: 0) # cached, as the default is
      warnings = []
      subject = core(client: client, ip_selector: ->(_r) { PUBLIC_IP }, block_condition: condition,
                     on_warn: ->(m) { warnings << m })

      lookups = Array.new(2) { subject.evaluate(Req.new) }

      assert(lookups.none?(&:blocked?), "#{condition}: never matches")
      assert_equal 1, warnings.length, "#{condition}: once"
      assert_match(/names #{Regexp.escape(path)}, which your plan does not include/, warnings.first)
      assert_raises(ArgumentError, "#{condition}: raised") do
        core(client: client, ip_selector: ->(_r) { PUBLIC_IP }, block_condition: condition,
             on_missing_field: :raise).evaluate(Req.new)
      end
      Typhoeus::Expectation.clear
    end
  end

  # An answer in the basics carries no `is_vpn` (spec 2026.11.28): a condition on it never matches
  # and is reported as a plan gap, never read as a false, the cached answer included, and raised
  # under `on_missing_field: :raise`.
  def test_a_condition_on_is_vpn_under_an_answer_without_it_is_a_plan_gap
    basics = MIDDLEWARE['conditions'].find { |c| c['name'] == 'is-vpn-past-the-days-full-answers' }['body']
    refute basics.key?('is_vpn')
    ip = basics['ip']
    [{ 'is_vpn' => true }, { is_vpn: true }, [{ 'is_vpn' => true }, { 'is_tor' => true }]].each do |condition|
      serving(basics)
      client = VPNDetection::Client.new(retries: 0) # cached, as the default is
      warnings = []
      subject = core(client: client, ip_selector: ->(_r) { ip }, block_condition: condition,
                     on_warn: ->(m) { warnings << m })

      lookups = Array.new(2) { subject.evaluate(Req.new) }

      assert(lookups.none?(&:blocked?), "#{condition}: never matches")
      assert_equal 1, warnings.length, "#{condition}: once"
      assert_match(/names is_vpn, which your plan does not include/, warnings.first)
      refute lookups.last.result.included?(:is_vpn), "#{condition}: the cached answer is the first's"
      assert_raises(ArgumentError, "#{condition}: raised") do
        core(client: client, ip_selector: ->(_r) { ip }, block_condition: condition,
             on_missing_field: :raise).evaluate(Req.new)
      end
      Typhoeus::Expectation.clear
    end
  end

  # The same condition under an answer that carries `is_vpn` is no plan gap, whatever its value.
  def test_a_condition_on_is_vpn_is_matched_where_it_is_served_and_no_plan_gap
    [true, false].each do |served|
      client, = serving({ 'ip' => PUBLIC_IP, 'is_vpn' => served })
      warnings = []
      lookup = core(client: client, ip_selector: ->(_r) { PUBLIC_IP }, block_condition: { is_vpn: true },
                    on_warn: ->(m) { warnings << m }).evaluate(Req.new)

      assert_equal served, lookup.blocked?
      assert_empty warnings
      Typhoeus::Expectation.clear
    end
  end

  def test_a_condition_on_the_as_type_is_matched_where_it_is_served_and_no_plan_gap
    client, = serving({ 'ip' => PUBLIC_IP, 'is_vpn' => false, 'asn' => ASN })
    warnings = []
    lookup = core(client: client, ip_selector: ->(_r) { PUBLIC_IP },
                  block_condition: { asn: { type: 'hosting' } }, on_warn: ->(m) { warnings << m })
                 .evaluate(Req.new)

    assert lookup.blocked?
    assert_empty warnings
  end

  def test_symbol_keys_work_as_well_as_strings
    client, = serving({ 'ip' => PUBLIC_IP, 'is_vpn' => true,
                        'vpn' => { 'provider' => 'nordvpn' } })
    lookup = core(client: client, ip_selector: ->(_r) { PUBLIC_IP },
                  block_condition: { is_vpn: true, vpn: { provider: 'NordVPN' } }).evaluate(Req.new)

    # A Ruby caller writes symbols; the corpus and the wire use strings. Both
    # have to reach the same answer or one of the two is a trap.
    assert lookup.blocked?
  end

  # A served answer from a public peer, never a bogon, which would pass
  # vacuously: the bot is blocked and the browser let through.
  def test_a_condition_on_is_bot_blocks_a_bot_and_passes_anyone_else
    bot_ip = '66.249.66.1'
    calls = stub_lookups(
      bot_ip => { body: { 'ip' => bot_ip, 'is_vpn' => false, 'is_bot' => true,
                          'bot' => { 'provider' => 'google', 'verified' => true } } },
      PUBLIC_IP => { body: { 'ip' => PUBLIC_IP, 'is_vpn' => false, 'is_bot' => false, 'bot' => {} } }
    )
    client = VPNDetection::Client.new(cache: false, retries: 0)
    by_bot = core(client: client, block_condition: { 'is_bot' => true })
    by_verified = core(client: client, block_condition: { bot: { verified: true } })

    assert by_bot.evaluate(Req.new({}, bot_ip)).blocked?
    assert by_verified.evaluate(Req.new({}, bot_ip)).blocked?
    refute by_bot.evaluate(Req.new({}, PUBLIC_IP)).blocked?
    refute by_verified.evaluate(Req.new({}, PUBLIC_IP)).blocked?
    assert_equal ["#{BASE_URL}/#{bot_ip}"] * 2 + ["#{BASE_URL}/#{PUBLIC_IP}"] * 2, calls
  end

  def test_selectors_read_what_they_say_they_read
    request = Req.new({ 'X-Forwarded-For' => '203.0.113.9, 70.41.3.18, 150.172.238.178' },
                      '10.0.0.1')

    assert_equal '10.0.0.1', SELECTORS.default.call(request)
    assert_equal '203.0.113.9', SELECTORS.xff.call(request)
    assert_equal '150.172.238.178', SELECTORS.xff(1).call(request)
    assert_equal '70.41.3.18', SELECTORS.xff(2).call(request)
    assert_equal '10.0.0.1', SELECTORS.header('CF-Connecting-IP').call(request)

    cloudflared = Req.new({ 'CF-Connecting-IP' => '198.51.100.4' }, '10.0.0.1')
    assert_equal '198.51.100.4', SELECTORS.header('CF-Connecting-IP').call(cloudflared)
    assert_equal '10.0.0.1', SELECTORS.xff.call(Req.new({}, '10.0.0.1'))
  end

  def test_an_unresolvable_address_warns_and_does_not_block
    warnings = []
    subject = VPNDetection::Middleware::Core.new(
      ->(_r) { nil },
      api_key: 'k_unresolved',
      block_condition: { 'is_vpn' => true },
      on_warn: ->(m) { warnings << m }
    )
    lookup = subject.evaluate(Req.new)

    refute lookup.blocked?
    assert_kind_of VPNDetection::Error, lookup.error
    assert_match(/could not resolve a client address/, warnings.first)
  end
end

# A regression test for a collision the Rails gem created, not a hypothetical:
# `defined?(Rails)` inside `module VPNDetection` resolves to
# `VPNDetection::Rails` before the top-level one, so the moment the
# vpndetection-rails gem defines that namespace, building any client raised
# NoMethodError on a module that has no `.logger`.
class RailsConstantCollisionTest < Minitest::Test
  def test_a_nested_rails_namespace_does_not_break_the_client
    VPNDetection.const_set(:Rails, Module.new) unless VPNDetection.const_defined?(:Rails, false)
    VPNDetection::Client.new(cache: false)
  ensure
    VPNDetection.send(:remove_const, :Rails) if VPNDetection.const_defined?(:Rails, false)
  end
end
