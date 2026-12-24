# frozen_string_literal: true

# A chunk told to wait, beside a chunk still in flight: the wait must not stop
# the other one, which then ran past its timeout and was sent again.

require_relative 'test_helper'

class BatchWaitTest < Minitest::Test
  include TestHelper

  def teardown
    @server&.stop
  end

  def test_a_retry_after_is_waited_out_with_no_request_in_flight
    sizes = []
    lock = Mutex.new
    @server = TestServer.new(delay: 0) do |_path, body|
      size = JSON.parse(body).fetch('ips').length
      again = lock.synchronize do
        sizes << size
        sizes.count(size) > 1
      end
      if size == 1 && !again
        [429, JSON.generate('error' => 'slow down'), { 'Retry-After' => '2' }]
      else
        sleep(0.7) if size > 1
        [200, TestServer.batch_body(body)]
      end
    end
    ips = (0..1000).map { |i| "9.#{i / 250}.#{i % 250}.1" }
    client = VPNDetection::Client.new(api_key: 'k_wait', base_url: @server.base_url, cache: false, retries: 1,
                                      timeout: 1.5)

    answers = client.lookup_batch(ips, concurrency: 2)

    assert(answers.values.all? { |a| a.is_a?(VPNDetection::Result) }, answers.values.grep(VPNDetection::Error).first&.message)
    assert_equal({ 1000 => 1, 1 => 2 }, sizes.tally, 'the chunk in flight was sent once')
  end
end
