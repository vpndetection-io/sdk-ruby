# frozen_string_literal: true

require_relative 'test_helper'

# What the generated wire layer ships. The generator emits more than the hand-written layer calls, and
# scripts/generate.sh drops what no one should reach for.
class WireLayerTest < Minitest::Test
  LIB = File.expand_path('../lib/vpndetection', __dir__)

  def test_key_expiry_is_sent_with_its_offset_and_fractional_seconds
    times = ['2027-04-01T00:00:00Z', '2027-04-01T04:05:06.123456789+05:30']
    client = VPNDetection::ApiClient.new
    times.each do |instant|
      expires = Time.iso8601(instant)
      model = VPNDetection::AccountCreateApikeyRequest.new(name: 'ci', expires: expires)
      body = JSON.parse(client.object_to_http_body(model))

      assert_equal instant, body.fetch('expires')
      assert_equal expires, model.expires
    end
  end

  # client.oauth is the surface for sign-in, so the generated class behind it is not shipped (6.0.0).
  def test_the_generated_authorization_class_is_not_shipped
    refute VPNDetection.const_defined?(:AuthorizationWireApi), 'AuthorizationWireApi is loaded'
    refute File.exist?(File.join(LIB, 'api', 'authorization_wire_api.rb')), 'its file is in the gem'
    assert_kind_of VPNDetection::OauthApi, VPNDetection::Client.new.oauth
  end

  # The API has answered no plan with `vpn.method` since 2026-10-20, so the generated model no longer
  # declares it (6.0.0). It was an accessor named `method`, which shadows Object#method.
  def test_the_generated_vpn_detail_has_no_method_member
    refute VPNDetection::VpnDetail.attribute_map.key?(:method)
    refute VPNDetection::VpnDetail.openapi_types.key?(:method)
    assert_equal %i[provider provider_name last_seen confidence], VPNDetection::VpnDetail.attribute_map.keys
    assert_equal Kernel, VPNDetection::VpnDetail.instance_method(:method).owner
  end
end
