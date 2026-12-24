# frozen_string_literal: true

# Printing anything that holds a client leaves the API key out.

require 'pp'

require_relative 'test_helper'
require 'vpndetection/middleware'

class InspectTest < Minitest::Test
  KEY = 'k_secret_in_inspect'

  def test_no_object_holding_the_key_prints_it
    client = VPNDetection::Client.new(api_key: KEY)
    core = VPNDetection::Middleware::Core.new(->(_r) {}, api_key: KEY)
    transport = client.instance_variable_get(:@transport)

    [client, client.database, client.oauth, core, transport, transport.config].each do |held|
      refute_includes held.inspect, KEY, held.class.name
      refute_includes held.pretty_inspect, KEY, held.class.name
    end
    assert_includes transport.inspect, 'base_url="https://api.vpndetection.io"'
  end
end
