# frozen_string_literal: true

# A batch answer whose maps are no object is unreadable as a whole.

require_relative 'test_helper'

class BatchAnswerTest < Minitest::Test
  include TestHelper

  def teardown
    Typhoeus::Expectation.clear
  end

  def test_a_map_that_is_no_object_is_retried_and_then_a_server_error
    answered = { '8.8.8.8' => { 'ip' => '8.8.8.8', 'is_vpn' => false } }
    [
      { 'results' => answered, 'errors' => [] }, { 'results' => answered, 'errors' => 'x' },
      { 'results' => answered, 'errors' => nil }, { 'results' => [], 'errors' => {} },
      { 'results' => nil }, {},
    ].each do |body|
      Typhoeus::Expectation.clear
      sent = []
      Typhoeus.stub("#{BASE_URL}/batch").and_return do |request|
        sent << request
        json_response(200, body)
      end
      entry = VPNDetection::Client.new(cache: false, retries: 1).lookup_batch(['8.8.8.8'])['8.8.8.8']

      assert_equal :server_error, entry.kind, body.keys.inspect
      assert_equal 2, sent.length, "#{body.inspect[0, 80]}: retried"
    end
  end
end
