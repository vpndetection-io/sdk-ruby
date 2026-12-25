# frozen_string_literal: true

# The shared cases' `retryAfter` and `unreadable` sections, each served by a real origin: what a 429's
# Retry-After comes to, and which 200 bodies are no answer.

require_relative 'test_helper'

class SharedAnswersTest < Minitest::Test
  include TestHelper

  RETRY_AFTER = TestHelper::CORPUS.fetch('retryAfter')
  UNREADABLE = TestHelper::CORPUS.fetch('unreadable')

  def setup
    @server = TestServer.new(delay: 0) { |_path, _body| @answer }
    @client = VPNDetection::Client.new(base_url: @server.base_url, cache: false, retries: 1)
  end

  def teardown
    @server.stop
  end

  def test_a_429_is_waited_out_backed_off_or_a_spent_quota_by_its_retry_after
    expected = { 'wait' => [:rate_limited, 2], 'backoff' => [:rate_limited, 2], 'quota' => [:quota_exceeded, 1] }
    RETRY_AFTER.fetch('cases').each do |c|
      value = c.fetch('value')
      @answer = [RETRY_AFTER.fetch('status'), JSON.generate(RETRY_AFTER.fetch('body')), { 'Retry-After' => value }]
      before = @server.paths.length
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)

      error = assert_raises(VPNDetection::Error, value) { @client.lookup('8.8.8.8') }

      took = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
      assert_equal expected.fetch(c.fetch('expect')), [error.kind, @server.paths.length - before], value
      assert_operator took, :<, 5, "#{value}: the header's time was slept"
    end
  end

  def test_a_200_that_is_no_answer_is_a_retried_server_error
    UNREADABLE.fetch('controls').each do |c|
      @answer = [UNREADABLE.fetch('status'), c.fetch('text')]

      assert_instance_of VPNDetection::Result, @client.lookup('8.8.8.8'), "unreadable/#{c.fetch('name')}"
    end

    wrong = UNREADABLE.fetch('cases').filter_map do |c|
      @answer = [UNREADABLE.fetch('status'), c.fetch('text')]
      outcome = outcome_of_lookup
      "unreadable/#{c.fetch('name')}: #{outcome}, want server_error" unless outcome == 'server_error'
    end

    assert_empty wrong, wrong.join("\n")
  end

  private

  # 'server_error' only for one that is retried and carries the status, as the cases ask.
  def outcome_of_lookup
    before = @server.paths.length
    @client.lookup('8.8.8.8')
    'answered'
  rescue VPNDetection::Error => e
    sent = @server.paths.length - before
    return e.kind.to_s unless e.kind == :server_error

    e.retryable? && e.status == UNREADABLE.fetch('status') && sent == 2 ? 'server_error' : "#{sent} requests"
  rescue StandardError => e
    e.class.name
  end
end
