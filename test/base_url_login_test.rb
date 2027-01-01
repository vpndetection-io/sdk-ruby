# frozen_string_literal: true

# A base URL whose password ends the host early names another host, and the key
# would go there, so an @ after the host is refused.

require_relative 'test_helper'
require 'vpndetection/middleware'

class BaseUrlLoginTest < Minitest::Test
  LOGIN = TestHelper::CORPUS['baseUrlLogin']
  PAST_HOST = LOGIN['refused'] + [
    'https://proxy.example.test/v1/@edge', 'https://proxy.example.test/v1?to=@edge',
    'https://proxy.example.test/#@edge', 'https://alice:123/456/@localhost',
  ]

  def test_port_zero_is_refused_where_the_base_url_is_set
    url = 'http://127.0.0.1:0'
    assert_raises(ArgumentError) { VPNDetection::Client.new(base_url: url) }
    assert_raises(ArgumentError) { VPNDetection::Middleware::Core.new(->(_r) {}, api_key: 'k', base_url: url) }
    assert VPNDetection::Client.new(base_url: 'http://127.0.0.1:1')
  end

  def test_corpus_an_at_past_the_host_is_refused_without_a_word_of_the_url
    PAST_HOST.each do |url|
      refused = [
        -> { VPNDetection::Client.new(api_key: 'k', base_url: url) },
        -> { VPNDetection::Middleware::Core.new(->(_r) {}, api_key: 'k', base_url: url) },
      ]
      refused.each do |build|
        error = assert_raises(ArgumentError, url) { build.call }

        assert_match(/\Abase_url must be an http or https URL with no @ after its host/, error.message, url)
        said = error.full_message(highlight: false)
        %w[alice 456 api.vpndetection proxy.example edge localhost].each { |part| refute_includes said, part, url }
      end
    end
  end

  def test_corpus_an_encoded_at_and_a_login_before_the_host_are_taken
    (LOGIN['accepted'] + ['https://user:pass@proxy.example.test/v1']).each do |url|
      assert VPNDetection::Client.new(base_url: url), url
    end
  end

  def test_a_port_past_65535_is_refused_where_the_base_url_is_set
    %w[http://127.0.0.1:65536 http://127.0.0.1:70000 https://proxy.example.test:99999999999999999999].each do |url|
      error = assert_raises(ArgumentError, url) { VPNDetection::Client.new(base_url: url) }

      assert_equal 'base_url must be an http or https URL with a port of 65535 or below', error.message
      assert_raises(ArgumentError, url) do
        VPNDetection::Middleware::Core.new(->(_r) {}, api_key: 'k', base_url: url)
      end
    end
    assert VPNDetection::Client.new(base_url: 'http://127.0.0.1:65535')
  end
end
