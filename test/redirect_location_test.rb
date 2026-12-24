# frozen_string_literal: true

# A download redirect whose Location is empty is no link.

require_relative 'test_helper'

class RedirectLocationTest < Minitest::Test
  include TestHelper

  def setup
    Typhoeus::Config.block_connection = true
  end

  def teardown
    Typhoeus::Config.block_connection = false
    Typhoeus::Expectation.clear
  end

  def test_an_empty_location_is_retried_and_then_a_server_error
    ['', '  '].each do |location|
      Typhoeus::Expectation.clear
      sent = []
      Typhoeus.stub(%r{/api/v1/database/download}).and_return do |request|
        sent << request
        Typhoeus::Response.new(code: 302, headers: { 'Location' => location })
      end
      client = VPNDetection::Client.new(api_key: 'k_redirect', retries: 1)

      error = assert_raises(VPNDetection::Error, location.inspect) { client.database.download_url('tor_ip_v1', 'mmdb') }
      assert_equal :server_error, error.kind
      assert_equal 2, sent.length, 'retried'
    end
  end
end
