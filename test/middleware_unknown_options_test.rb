# frozen_string_literal: true

require_relative 'test_helper'
require 'minitest/mock'
require 'vpndetection/middleware'

# An option the middleware does not read did nothing and said nothing: `block_conditon: { is_vpn: true }` built,
# and a VPN visitor got the page where the right spelling refuses one, as `allow_bot`, `failclosed`, `timeout_ms`
# and `bogus` did (measured on 6.1.1). Building now warns of each stray key, once, naming the nearest option, and
# never raises, so an app already carrying one keeps booting.
class MiddlewareUnknownOptionsTest < Minitest::Test
  include TestHelper

  PUBLIC_IP = '45.83.91.1'
  Req = Struct.new(:headers, :ip)
  SELECTORS = VPNDetection::Middleware::Selectors.new do |request|
    VPNDetection::Middleware::RequestView.new(header: ->(_name) {}, framework_ip: -> { request.ip })
  end

  # What the middleware documents, written out here and not read from the code under test.
  FULL_SET = {
    block_condition: { is_vpn: true },
    ip_selector: ->(_request) { PUBLIC_IP },
    allow_bots: true,
    fail_closed: true,
    on_missing_field: :ignore,
    skip: ->(_request) { false },
    retries: 1,
    logger: Logger.new(nil),
    client: VPNDetection::Client.new(cache: false, retries: 0),
    api_key: 'k_full_set',
    base_url: 'http://127.0.0.1:9',
    timeout: 3,
  }.freeze

  STRAY = {
    block_conditon: { is_vpn: true },
    allow_bot: true,
    failclosed: true,
    timeout_ms: 5,
    bogus: 1,
  }.freeze

  def setup
    Typhoeus::Expectation.clear
  end

  def teardown
    Typhoeus::Expectation.clear
  end

  # The core and every warning it made while it was built, through `on_warn`. A
  # key is given, since one without a key or a client is warned of too.
  def build(**options)
    warnings = []
    core = VPNDetection::Middleware::Core.new(SELECTORS.default, api_key: 'k_build', **options,
                                                                 on_warn: ->(message) { warnings << message })
    [core, warnings]
  end

  def warnings_naming(warnings, key)
    warnings.select { |message| message.match?(/#{Regexp.escape(key.inspect)}(?!\w)/) }
  end

  def test_each_stray_option_is_warned_of_once_naming_it_and_the_nearest_option
    _core, warnings = build(**STRAY)

    assert_equal STRAY.length, warnings.length
    { block_conditon: :block_condition, allow_bot: :allow_bots, failclosed: :fail_closed,
      timeout_ms: :timeout }.each do |key, nearest|
      named = warnings_naming(warnings, key)

      assert_equal 1, named.length, "one warning names #{key.inspect}: #{warnings.inspect}"
      assert_match(/#{Regexp.escape(nearest.inspect)}(?!\w)/, named.first, "#{key.inspect} names #{nearest.inspect}")
    end
    nothing_near = warnings_naming(warnings, :bogus)

    assert_equal 1, nothing_near.length
    refute_match(/did you mean/i, nothing_near.first, 'no option is near enough to suggest')
  end

  # `timeout_ms: 2500` read as `timeout: 2500` would hold a visitor for 42 minutes.
  def test_the_suggestion_for_timeout_says_it_is_in_seconds
    _core, warnings = build(timeout_ms: 2500)

    assert_match(/seconds/, warnings.first)
  end

  # The same line the README writes, the key and a condition, with the condition's option misspelled.
  def test_a_misspelled_block_condition_is_warned_of_as_the_documented_form_builds_it
    _out, err = capture_io do
      VPNDetection::Middleware::Core.new(SELECTORS.default, api_key: 'k_readme', block_conditon: { is_vpn: true })
    end

    assert_match(/\A\[vpndetection\] /, err)
    assert_match(/:block_conditon(?!\w)/, err)
    assert_match(/:block_condition(?!\w)/, err)
  end

  def test_a_correctly_spelled_full_option_set_warns_of_nothing
    _out, err = capture_io { @built = build(**FULL_SET) }

    assert_empty @built.last
    assert_empty err
    _out, err = capture_io { VPNDetection::Middleware::Core.new(SELECTORS.default, **FULL_SET) }

    assert_empty err, 'no on_warn: nothing reaches standard error either'
  end

  # A new option read in core.rb and left out of OPTIONS would be warned of on every app that sets it.
  def test_the_known_options_are_exactly_the_ones_the_core_reads
    source = File.read(File.expand_path('../lib/vpndetection/middleware/core.rb', __dir__))
    read = source.scan(/\boptions(?:\[:(\w+)\]|\.fetch\(:(\w+))/).flatten.compact.map(&:to_sym).uniq

    assert_equal read.sort, VPNDetection::Middleware::Core::OPTIONS.sort
    assert_equal FULL_SET.keys.sort, (VPNDetection::Middleware::Core::OPTIONS - [:on_warn]).sort
  end

  # Option names are symbols: a string reads as no option, so a key from a YAML file or JSON would do nothing.
  def test_a_string_key_is_warned_of_with_the_symbol_to_write
    _core, warnings = build(**{ 'block_condition' => { is_vpn: true } })

    assert_equal 1, warnings.length
    assert_match(/"block_condition"/, warnings.first)
    assert_match(/:block_condition(?!\w)/, warnings.first)
  end

  def test_a_stray_option_never_stops_the_middleware_building_or_serving
    calls = stub_lookups(PUBLIC_IP => { body: { 'ip' => PUBLIC_IP, 'is_vpn' => true } })
    client = VPNDetection::Client.new(cache: false, retries: 0)
    core, warnings = build(client: client, **STRAY)
    lookup = core.evaluate(Req.new({}, PUBLIC_IP))

    assert_equal STRAY.length, warnings.length
    assert_equal PUBLIC_IP, lookup.ip
    assert_equal true, lookup.result.is_vpn
    assert_equal 1, calls.length
  end

  # A misconfiguration is the same on every request: saying so once is a warning, a million times an outage.
  def test_a_stray_option_is_warned_of_when_built_and_never_again_per_request
    stub_lookups(PUBLIC_IP => { body: { 'ip' => PUBLIC_IP, 'is_vpn' => false } })
    core, warnings = build(client: VPNDetection::Client.new(cache: false, retries: 0), failclosed: true)
    3.times { core.evaluate(Req.new({}, PUBLIC_IP)) }

    assert_equal 1, warnings.length
  end

  def test_without_did_you_mean_the_warning_still_names_the_stray_option_and_the_options_there_are
    skip 'DidYouMean is not loaded' unless defined?(::DidYouMean::SpellChecker)
    checker = ::DidYouMean.send(:remove_const, :SpellChecker)
    _core, warnings = build(block_conditon: { is_vpn: true })

    assert_equal 1, warnings.length
    assert_match(/:block_conditon(?!\w)/, warnings.first)
    assert_match(/block_condition/, warnings.first, 'the options are listed where none is suggested')
  ensure
    ::DidYouMean.const_set(:SpellChecker, checker) if checker
  end

  def test_a_suggestion_that_fails_never_stops_the_middleware_building
    skip 'DidYouMean is not loaded' unless defined?(::DidYouMean::SpellChecker)
    warnings = nil
    ::DidYouMean::SpellChecker.stub(:new, ->(**) { raise 'boom' }) do
      _core, warnings = build(block_conditon: { is_vpn: true })
    end

    assert_equal 1, warnings.length
    assert_match(/:block_conditon(?!\w)/, warnings.first)
  end

  # The adapter's own keys are its business: it passes them to the core as known, so they are never strays.
  def test_an_adapters_own_options_are_known_and_are_suggested
    warnings = []
    VPNDetection::Middleware::Core.new(SELECTORS.default, known_options: %i[on_blocked enabled], api_key: 'k_own',
                                                          on_blocked: 1, enabled: true, on_blockd: 2,
                                                          on_warn: ->(message) { warnings << message })

    assert_equal 1, warnings.length
    assert_match(/:on_blockd(?!\w)/, warnings.first)
    assert_match(/:on_blocked(?!\w)/, warnings.first)
  end
end
