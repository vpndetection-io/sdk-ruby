# frozen_string_literal: true

require_relative 'test_helper'
require 'vpndetection/middleware'

# ISP Proxy IP: `is_ispproxy` and its `ispproxy` detail, a paid plan's, read as every other paid member is.
# The corpus pins the populated and the empty detail; these are what it does not say.
class IspproxyTest < Minitest::Test
  include TestHelper

  IP = '45.83.91.1'

  DETAIL = {
    'provider' => 'brightdata', 'provider_name' => 'Bright Data', 'first_seen' => '2026-08-11',
    'last_seen' => '2026-09-02', 'confidence' => 'medium'
  }.freeze

  def teardown
    Typhoeus::Expectation.clear
  end

  def lookup(body)
    stub_lookups(IP => { body: { 'ip' => IP, 'is_vpn' => false }.merge(body) })
    VPNDetection::Client.new(cache: false, retries: 0).lookup(IP)
  end

  def test_a_flagged_address_carries_its_detail_as_served
    result = lookup('is_ispproxy' => true, 'ispproxy' => DETAIL)

    assert_equal true, result.is_ispproxy
    assert result.ispproxy?
    assert result.included?(:is_ispproxy)
    assert result.included?(:ispproxy)
    assert_equal DETAIL, result.ispproxy
    assert_equal %w[provider provider_name first_seen last_seen confidence], result.ispproxy.keys
  end

  def test_the_detail_is_its_own_shape_with_no_hit_counts
    assert_equal %i[provider provider_name first_seen last_seen confidence],
                 VPNDetection::IspproxyDetail.attribute_map.keys
    assert_equal 'IspproxyDetail', VPNDetection::LookupResponse.openapi_types.fetch(:ispproxy).to_s
    refute_includes VPNDetection::IspproxyDetail.attribute_map.keys, :hits
  end

  def test_an_unflagged_address_carries_an_empty_detail
    result = lookup('is_ispproxy' => false, 'ispproxy' => {})

    assert_equal false, result.is_ispproxy
    refute result.ispproxy?
    assert result.included?(:is_ispproxy)
    assert_equal({}, result.ispproxy)
  end

  # A plan without it reads the language's absence, never false or an empty object.
  def test_an_answer_without_it_reads_as_absent
    result = lookup({})

    assert_nil result.is_ispproxy
    assert_equal false, result.ispproxy?, 'the predicate never answers nil'
    refute result.included?(:is_ispproxy)
    assert_nil result.ispproxy
    refute result.included?(:ispproxy)
  end

  def test_an_unattributed_range_keeps_its_empty_provider
    result = lookup('is_ispproxy' => true, 'ispproxy' => DETAIL.merge('provider' => '', 'provider_name' => ''))

    assert_equal '', result.ispproxy['provider']
    assert_equal '', result.ispproxy['provider_name']
  end

  # A confidence the pinned spec lacks is handed back as served, as every closed vocabulary is.
  def test_a_confidence_outside_the_three_is_handed_back_as_served
    %w[high medium low certain].each do |confidence|
      result = lookup('is_ispproxy' => true, 'ispproxy' => DETAIL.merge('confidence' => confidence))

      assert_equal confidence, result.ispproxy['confidence']
      assert_equal confidence, result.ispproxy.fetch('confidence')
    end
    detail = VPNDetection::IspproxyDetail.build_from_hash(DETAIL.merge('confidence' => 'certain'))
    assert_equal 'certain', detail.confidence
  end

  def test_a_bogon_is_answered_false_and_empty
    result = VPNDetection::Client.new.lookup('10.0.0.1')

    assert_equal false, result.is_ispproxy
    assert result.included?(:is_ispproxy)
    assert_equal({}, result.ispproxy)
    assert result.included?(:ispproxy)
  end

  # The core matches a condition against the answer as served, so the new members need no list kept in step.
  def test_a_block_condition_names_the_flag_and_its_detail
    condition = VPNDetection::Middleware::Condition
    result = lookup('is_ispproxy' => true, 'ispproxy' => DETAIL)

    assert condition.matches?({ is_ispproxy: true }, result)
    assert condition.matches?({ ispproxy: { confidence: %w[high medium] } }, result)
    assert condition.matches?({ ispproxy: { provider: 'BrightData' } }, result)
    refute condition.matches?({ ispproxy: { confidence: 'low' } }, result)
    assert_empty condition.missing_members({ is_ispproxy: true, ispproxy: { confidence: 'medium' } }, result)

    free = lookup({})
    refute condition.matches?({ is_ispproxy: true }, free)
    assert_equal %w[is_ispproxy ispproxy],
                 condition.missing_members({ is_ispproxy: true, ispproxy: { confidence: 'medium' } }, free).sort
  end

  def test_a_batch_entry_reads_it_too
    stub_lookups(IP => { body: { 'ip' => IP, 'is_vpn' => false, 'is_ispproxy' => true, 'ispproxy' => DETAIL } })
    entry = VPNDetection::Client.new(cache: false, retries: 0).lookup_batch([IP]).fetch(IP)

    assert_equal true, entry.is_ispproxy
    assert_equal DETAIL, entry.ispproxy
  end

  def test_a_detail_that_is_not_an_object_is_refused
    stub_lookups(IP => { body: { 'ip' => IP, 'is_vpn' => false, 'is_ispproxy' => true, 'ispproxy' => 'x' } })
    error = assert_raises(VPNDetection::Error) { VPNDetection::Client.new(cache: false, retries: 0).lookup(IP) }

    assert_equal :server_error, error.kind
  end
end
