# frozen_string_literal: true

# The Ruby values a block condition may hold beside the wire's own: a Symbol and
# a Range, and what is refused because no answer could ever match it.

require_relative 'test_helper'
require 'vpndetection/middleware'

class MiddlewareValuesTest < Minitest::Test
  include TestHelper

  PUBLIC_IP = '146.70.116.130'
  BODY = {
    'ip' => PUBLIC_IP, 'is_vpn' => true,
    'location' => { 'continent' => 'EU', 'continent_name' => 'Europe', 'country' => 'AT',
                    'country_name' => 'Austria', 'timezone' => 'Europe/Vienna', 'currency_code' => 'EUR',
                    'currency_name' => 'Euro', 'currency_symbol' => 'E', 'flag_emoji' => 'AT',
                    'flag_unicode' => 'U+1F1E6 U+1F1F9' },
    'asn' => { 'asn' => 212_238, 'name' => 'Datacamp', 'domain' => 'datacamp.co.uk',
               'prefix' => '146.70.116.0/24', 'country' => 'GB', 'rpki_status' => 'valid' },
  }.freeze

  def teardown
    Typhoeus::Expectation.clear
  end

  def blocked?(condition)
    stub_lookups(PUBLIC_IP => { body: BODY })
    warnings = []
    core = VPNDetection::Middleware::Core.new(
      ->(_r) { PUBLIC_IP }, client: VPNDetection::Client.new(cache: false), block_condition: condition,
                            on_warn: ->(m) { warnings << m }
    )
    blocked = core.evaluate(Object.new).blocked?
    assert_empty warnings
    blocked
  end

  def test_an_explicitly_empty_condition_list_is_refused
    error = assert_raises(ArgumentError) do
      VPNDetection::Middleware::Core.new(->(_r) {}, api_key: 'k_values', block_condition: [])
    end
    assert_includes error.message, 'constrains nothing'
    refute VPNDetection::Middleware::Core.new(->(_r) {}, api_key: 'k_values').blocking?
  end

  def test_a_symbol_matches_as_its_name_without_case
    assert blocked?({ location: { country: :AT } })
    assert blocked?({ location: { country: :at } })
    assert blocked?({ location: { country: [:DE, :AT] } })
    refute blocked?({ location: { country: :DE } })
    refute blocked?({ asn: { asn: :AT } })
  end

  def test_a_range_covers_a_number
    assert blocked?({ asn: { asn: 200_000..220_000 } })
    assert blocked?({ asn: { asn: 212_238.. } })
    assert blocked?({ asn: { asn: [1..5, 212_000..213_000] } })
    refute blocked?({ asn: { asn: 1...212_238 } })
    refute blocked?({ location: { country: 1..5 } })
  end

  def test_a_value_no_answer_can_match_is_refused_when_the_middleware_is_built
    {
      { location: { country: /AT/ } } => 'location.country is a Regexp',
      { location: { country: [Object.new] } } => 'location.country is a Object',
      { asn: { asn: 'a'..'z' } } => 'asn.asn is a Range that holds no number',
      { asn: { asn: 5..1 } } => 'asn.asn is a Range that holds no number',
      { asn: { asn: nil..nil } } => 'asn.asn is a Range that holds no number',
    }.each do |condition, said|
      e = assert_raises(ArgumentError, condition.inspect) do
        VPNDetection::Middleware::Core.new(->(_r) {}, api_key: 'k_values', block_condition: condition)
      end
      assert_includes e.message, said
    end
  end
end
