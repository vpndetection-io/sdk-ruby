# frozen_string_literal: true

require_relative 'test_helper'

# An answer carrying `cap_reached: true` raises `quota_exceeded` instead of being handed back as if it
# were the answer the key paid for. The corpus pins each call's raise; these are what it does not say.
class CappedTest < Minitest::Test
  include TestHelper

  IP = '146.70.116.130'
  MESSAGE = "the organization's lookups with every field are used; this answer has the basics"

  CAPPED = {
    'ip' => IP, 'is_relay' => false, 'is_tor' => false, 'relay' => {}, 'tor' => {},
    'asn' => { 'asn' => 9009, 'name' => 'M247 Europe SRL', 'domain' => 'm247global.com',
               'prefix' => '146.70.116.0/24', 'country' => 'US', 'rpki_status' => 'valid' },
    'cap_reached' => true
  }.freeze

  def teardown
    Typhoeus::Expectation.clear
  end

  def test_a_capped_lookup_raises_quota_exceeded_with_its_answer_and_is_sent_once
    calls = stub_lookups(IP => { body: CAPPED })
    error = assert_raises(VPNDetection::Error) { VPNDetection::Client.new(retries: 3).lookup(IP) }

    assert_equal :quota_exceeded, error.kind
    assert_equal false, error.retryable?
    assert_equal 200, error.status
    assert_nil error.retry_after_seconds
    assert_equal MESSAGE, error.message
    assert_kind_of VPNDetection::Result, error.result
    assert_equal IP, error.result.ip
    assert_equal true, error.result.cap_reached
    assert_equal CAPPED, error.result.raw
    assert_equal 1, calls.length, 'a capped answer is never retried'
  end

  def test_the_message_names_no_figure_and_no_plan
    assert_equal MESSAGE, VPNDetection::Error.capped(VPNDetection::Result.new(CAPPED)).message
    refute_match(/\d|plan|free|paid/, MESSAGE)
  end

  def test_no_error_but_a_capped_answers_carries_a_result
    stub_lookups(IP => { status: 500, body: { 'error' => 'boom' } })
    error = assert_raises(VPNDetection::Error) { VPNDetection::Client.new(retries: 0).lookup(IP) }

    assert_nil error.result
  end

  def test_my_ip_raises_a_capped_answer_as_a_lookup_does
    stub_lookups('myip' => { body: CAPPED })
    error = assert_raises(VPNDetection::Error) { VPNDetection::Client.new(api_key: 'k', retries: 0).my_ip }

    assert_equal :quota_exceeded, error.kind
    assert_equal IP, error.result.ip
  end

  def test_an_answer_that_is_not_capped_is_returned
    stub_lookups(IP => { body: CAPPED.merge('cap_reached' => false, 'is_vpn' => true) })
    client = VPNDetection::Client.new

    assert_equal true, client.lookup(IP).is_vpn
    assert_equal false, client.lookup(IP).cap_reached
  end

  # A bogon is answered locally and carries no flag; an answer to no key does not either, and a keyless
  # day spent is already a 429.
  def test_a_bogon_and_a_keyless_answer_never_raise
    calls = stub_lookups('1.1.1.1' => { body: { 'ip' => '1.1.1.1', 'is_vpn' => false } })
    client = VPNDetection::Client.new

    bogon = client.lookup('10.0.0.1')
    assert bogon.bogon?
    assert_nil bogon.cap_reached
    keyless = client.lookup('1.1.1.1')
    assert_nil keyless.cap_reached
    assert_equal false, keyless.cap_reached?
    batch = client.lookup_batch(['10.0.0.1', '1.1.1.1'])
    assert(batch.values.all?(VPNDetection::Result))
    assert_equal 1, calls.length
  end

  def test_no_client_option_turns_it_off
    stub_lookups(IP => { body: CAPPED })
    [{}, { cache: false }, { retries: 0 }, { api_key: 'key', cache: false, retries: 0 }].each do |options|
      assert_raises(VPNDetection::Error, options.inspect) { VPNDetection::Client.new(**options).lookup(IP) }
    end
    assert_raises(ArgumentError) { VPNDetection::Client.new(raise_on_cap: false) }
  end

  # Waiters on a flight whose answer is capped raise as its leader does, off the one request.
  def test_concurrent_lookups_of_a_capped_address_all_raise_off_one_request
    server = TestServer.new(delay: 0.2) { |_path, _body| [200, JSON.generate(CAPPED)] }
    client = VPNDetection::Client.new(base_url: server.base_url)

    outcomes = Array.new(8) do
      Thread.new do
        client.lookup(IP)
        :returned
      rescue VPNDetection::Error => e
        e
      end
    end.map(&:value)

    assert_equal ["/#{IP}"], server.paths, 'eight concurrent lookups send one request'
    assert(outcomes.all? { |o| o.is_a?(VPNDetection::Error) && o.kind == :quota_exceeded && o.result.ip == IP })
  ensure
    server&.stop
  end

  # A batch joining a lookup's flight takes that entry as the error it is, and a lookup joining a batch's
  # flight raises it.
  def test_a_batch_and_a_lookup_share_a_capped_address_as_one_error
    server = TestServer.new(delay: 0.2) do |path, body|
      if path == '/batch'
        ips = JSON.parse(body).fetch('ips')
        [200, JSON.generate({ 'results' => ips.to_h { |ip| [ip, CAPPED.merge('ip' => ip)] }, 'errors' => {} })]
      else
        [200, JSON.generate(CAPPED.merge('ip' => path[1..]))]
      end
    end
    client = VPNDetection::Client.new(base_url: server.base_url)

    single = Thread.new { assert_raises(VPNDetection::Error) { client.lookup('9.9.9.2') } }
    sleep 0.05
    batch = client.lookup_batch(['9.9.9.2', '9.9.9.3'])
    assert_equal ['/9.9.9.2', '/batch'], server.paths.sort
    assert_kind_of VPNDetection::Error, batch['9.9.9.2']
    assert_equal :quota_exceeded, batch['9.9.9.2'].kind
    assert_equal '9.9.9.2', batch['9.9.9.2'].result.ip
    assert_equal '9.9.9.2', single.value.result.ip

    first = Thread.new { client.lookup_batch(['9.9.9.4', '9.9.9.5']) }
    sleep 0.05
    late = assert_raises(VPNDetection::Error) { client.lookup('9.9.9.5') }
    assert_equal 3, server.paths.size, 'a lookup of an address a batch is fetching sends nothing'
    assert_equal :quota_exceeded, late.kind
    assert_equal :quota_exceeded, first.value['9.9.9.5'].kind
  ensure
    server&.stop
  end

  # trial_expired is not in the spec from 2026.11.29, so no reader stands for it.
  def test_trial_expired_is_gone
    result = VPNDetection::Result.new(CAPPED)

    refute_respond_to result, :trial_expired
    refute_respond_to result, :trial_expired?
    refute VPNDetection::LookupResponse.attribute_map.key?(:trial_expired)
  end

  # `is_vpn` and the AS's `type` are not in a capped answer, and read as the language's absence.
  def test_the_held_members_read_as_absent_on_a_capped_answer
    result = VPNDetection::Result.new(CAPPED)

    assert_nil result.is_vpn
    refute result.included?(:is_vpn)
    assert_nil result.asn['type']
    refute result.asn.key?('type')
  end
end
