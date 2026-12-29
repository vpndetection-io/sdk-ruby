# frozen_string_literal: true

# A key or base URL in an encoding no request holds is refused by name.

require_relative 'test_helper'
require 'vpndetection/middleware'

class RefusedEncodingTest < Minitest::Test
  def test_a_key_or_base_url_that_is_no_usable_text_is_an_argument_error_naming_the_option
    wide = %w[UTF-16LE UTF-16BE UTF-16 UTF-32LE].to_h { |name| [name, ->(text) { text.encode(name) }] }
    wide['bad UTF-8'] = ->(text) { "#{text}\xff" }
    wide.each do |name, as|
      { api_key: 'k_s3cretpw', base_url: 'https://alice:s3cretpw@h.test' }.each do |option, value|
        why = "#{option} #{name}"
        error = assert_raises(ArgumentError, why) { VPNDetection::Client.new(option => as.call(value)) }

        assert_match(/\A#{option} must be/, error.message, why)
        refute_includes error.full_message(highlight: false).b.delete("\0"), 's3cret', why
        assert_raises(ArgumentError, why) do
          VPNDetection::Middleware::Core.new(->(_r) {}, option => as.call(value))
        end
      end
    end
    assert_instance_of VPNDetection::Client, VPNDetection::Client.new(api_key: 'k'.b)
  end
end
