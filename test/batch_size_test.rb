# frozen_string_literal: true

# POST /batch refuses a body past 3 MB whole, with a 413, so a chunk is cut by its bytes too.

require_relative 'test_helper'

class BatchSizeTest < Minitest::Test
  include TestHelper

  LIMIT = 3 * 1024 * 1024

  def teardown
    @server&.stop
  end

  # Refuses a long body as the API does, and answers every address bar the junk.
  def origin
    @bodies = []
    @server = TestServer.new(delay: 0) do |_path, body|
      @bodies << body.bytesize
      next [413, JSON.generate({ 'error' => 'request body too large' })] if body.bytesize > LIMIT

      good, junk = JSON.parse(body).fetch('ips').partition { |ip| ip.start_with?('45.') }
      [200, JSON.generate({ 'results' => good.to_h { |ip| [ip, { 'ip' => ip, 'is_vpn' => true }] },
                            'errors' => junk.to_h { |ip| [ip, { 'status' => 400, 'error' => 'not an address' }] } })]
    end
    VPNDetection::Client.new(base_url: @server.base_url, cache: false, retries: 0)
  end

  def good(count)
    Array.new(count) { |i| "45.83.#{i / 250}.#{(i % 250) + 1}" }
  end

  def test_long_junk_lines_never_fail_the_addresses_sent_with_them
    addresses = good(600)
    junk = Array.new(400) { |i| "#{i}-".ljust(9000, 'x') }
    answers = origin.lookup_batch(addresses + junk)

    assert_equal addresses + junk, answers.keys
    assert_equal 600, answers.values_at(*addresses).grep(VPNDetection::Result).length
    assert_equal [[:bad_request, 400]], answers.values_at(*junk).map { |e| [e.kind, e.status] }.uniq
    assert_operator @bodies.max, :<=, LIMIT
  end

  def test_an_entry_too_long_for_any_body_is_sent_alone_and_takes_its_own_413
    huge = 'x' * 3_200_000
    answers = origin.lookup_batch([huge, '45.83.91.1'])

    assert_instance_of VPNDetection::Result, answers['45.83.91.1']
    assert_equal [:bad_request, 413], [answers[huge].kind, answers[huge].status]
    assert_equal 2, @bodies.length
  end

  # 500 characters an agent, four times as many once escaped.
  def test_agents_and_json_escaping_are_counted
    addresses = good(1000)
    agents = addresses.to_h { |ip| [ip, "\"\u0001" * 500] }
    answers = origin.lookup_batch(addresses, user_agents: agents)

    assert_equal 1000, answers.values.grep(VPNDetection::Result).length
    assert_operator @bodies.max, :<=, LIMIT
    assert_equal 2, @bodies.length, 'cut near the limit, not one request an address'
  end
end
