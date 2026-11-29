# frozen_string_literal: true

require_relative 'test_helper'

# What the generated wire layer ships. The generator emits more than the hand-written layer calls, and
# scripts/generate.sh drops what no one should reach for.
class WireLayerTest < Minitest::Test
  LIB = File.expand_path('../lib/vpndetection', __dir__)

  # client.oauth is the surface for sign-in, so the generated class behind it is not shipped (6.0.0).
  def test_the_generated_authorization_class_is_not_shipped
    refute VPNDetection.const_defined?(:AuthorizationWireApi), 'AuthorizationWireApi is loaded'
    refute File.exist?(File.join(LIB, 'api', 'authorization_wire_api.rb')), 'its file is in the gem'
    assert_kind_of VPNDetection::OauthApi, VPNDetection::Client.new.oauth
  end
end
