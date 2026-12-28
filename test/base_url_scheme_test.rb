# frozen_string_literal: true

# A base URL that names no http(s) host is refused where it is set.

require_relative 'test_helper'
require 'vpndetection/middleware'

class BaseUrlSchemeTest < Minitest::Test
  def test_a_base_url_that_is_no_http_url_raises_argument_error_without_quoting_it
    ['api.example', '', '//api.example', 'localhost:8080', 'http://', 'ftp://s3cret@api.example',
     's3cret@api.example'].each do |url|
      error = assert_raises(ArgumentError, url.inspect) { VPNDetection::Client.new(base_url: url) }

      assert_match(/\Abase_url must be an http or https URL/, error.message, url.inspect)
      refute_includes error.full_message(highlight: false), 's3cret'
    end
    assert_raises(ArgumentError) { VPNDetection::Middleware::Core.new(->(_r) {}, api_key: 'k', base_url: 'api.example') }
  end

  def test_an_http_url_is_taken_in_any_case
    ['HTTPS://api.example', 'http://127.0.0.1:8080/prefix', 'https://[::1]:9000'].each do |url|
      assert VPNDetection::Client.new(base_url: url), url
    end
  end
end
