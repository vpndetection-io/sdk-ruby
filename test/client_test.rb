# frozen_string_literal: true

# What the shared corpus cannot pin: the Ruby surface, the retry policy's cost in
# requests, and the concurrency a batch genuinely reaches.

require 'yaml'

require_relative 'test_helper'
require 'vpndetection/middleware'

class ClientTest < Minitest::Test
  include TestHelper

  OK_BODY = { 'ip' => '1.1.1.1', 'is_vpn' => false }.freeze

  def teardown
    Typhoeus::Config.block_connection = false
    Typhoeus::Expectation.clear
  end

  def test_a_bogon_answer_leaves_the_callers_strings_mutable
    client = VPNDetection::Client.new
    single = +'10.1.2.3'
    batched = +'10.1.2.4'
    answer = client.lookup(single)
    batch = client.lookup_batch([batched])

    refute_predicate single, :frozen?
    refute_predicate batched, :frozen?
    single.clear
    batched.clear
    assert_equal '10.1.2.3', answer.ip
    assert_equal '10.1.2.4', batch.fetch('10.1.2.4').ip
  end

  # railties' minitest plugin defines a bare ::Rails, with no logger, in any
  # bundle that holds railties, before or without Rails itself loading.
  def test_a_client_builds_beside_a_rails_constant_without_a_logger
    defined_here = !defined?(::Rails)
    Object.const_set(:Rails, Module.new) if defined_here

    assert_instance_of VPNDetection::Client, VPNDetection::Client.new(api_key: 'k_rails', cache: false)
  ensure
    Object.send(:remove_const, :Rails) if defined_here
  end

  def test_the_bogon_predicate_is_the_same_answer_on_the_module_and_on_a_client
    client = VPNDetection::Client.new
    %w[10.0.0.1 8.8.8.8 ::1 2606:4700:4700::1111 notanip].each do |ip|
      assert_equal VPNDetection.bogon?(ip), client.bogon?(ip), ip
    end
  end

  def test_a_bogon_answer_is_wider_than_a_free_plan_answer
    stub_lookups('1.1.1.1' => { body: OK_BODY })
    client = VPNDetection::Client.new
    served = client.lookup('1.1.1.1')

    refute served.included?('is_hosting')
    assert client.lookup('10.0.0.1').included?('is_hosting'),
           'a bogon answer carries the widest shape whatever the plan'
  end

  def test_a_result_is_frozen_so_a_cached_answer_cannot_be_poisoned
    body = { 'ip' => '45.83.91.1', 'is_vpn' => true, 'vpn' => { 'provider' => 'mullvad' } }
    stub_lookups('45.83.91.1' => { body: body })
    result = VPNDetection::Client.new.lookup('45.83.91.1')

    assert result.frozen?
    assert result.raw.frozen?
    assert result.vpn.frozen?
    assert_raises(FrozenError) { result.raw['is_vpn'] = false }
  end

  # A zone names the interface a link-local peer came through and is no part of the address.
  # IPAddr alone refuses `br-lan` and `eth0.100`, and the API refuses any zone.
  def test_a_zoned_bogon_is_answered_locally_under_the_text_as_passed
    calls = stub_lookups({})
    client = VPNDetection::Client.new
    zoned = ['fe80::1%eth0', 'fe80::1%br-lan', 'fe80::1%eth0.100', '::ffff:10.0.0.1%eth0', '[fe80::1%br-lan]']

    zoned.each do |ip|
      result = client.lookup(ip)
      assert result.bogon?, ip
      assert_equal ip, result.ip
    end
    batched = client.lookup_batch(zoned)

    assert_equal zoned, batched.keys
    assert_equal zoned, batched.values.map(&:ip)
    assert_empty calls
  end

  # A prefix is no address, with a zone or without: the zone is cut from an address alone.
  def test_a_prefix_with_a_zone_is_no_address
    stub_lookups({})
    client = VPNDetection::Client.new(retries: 0)

    ['fe80::1%eth0/64', '2606:4700::%eth0/32'].each do |ip|
      refute VPNDetection.bogon?(ip), ip
      error = assert_raises(VPNDetection::Error) { client.lookup(ip) }
      assert_equal :bad_request, error.kind, ip
    end
  end

  def test_a_served_is_bogon_reaches_the_result
    stub_lookups(
      '8.8.8.8' => { body: { 'ip' => '8.8.8.8', 'is_bogon' => true, 'is_vpn' => false } },
      '8.8.4.4' => { body: { 'ip' => '8.8.4.4', 'is_bogon' => false, 'is_vpn' => false } }
    )
    client = VPNDetection::Client.new(cache: false)

    assert client.lookup('8.8.8.8').bogon?
    refute client.lookup('8.8.4.4').bogon?
    batch = client.lookup_batch(['8.8.8.8', '8.8.4.4'])
    assert batch['8.8.8.8'].bogon?
    refute batch['8.8.4.4'].bogon?
  end

  def test_a_404_is_never_retried
    calls = stub_lookups('1.1.1.1' => { status: 404, body: { 'rc' => 'NOT_FOUND' } })
    client = VPNDetection::Client.new(retries: 2)

    error = assert_raises(VPNDetection::Error) { client.lookup('1.1.1.1') }
    assert_equal :bad_request, error.kind
    assert_equal 1, calls.length, 'a client error must cost exactly one request'
  end

  def test_a_429_without_retry_after_is_never_retried
    calls = stub_lookups('1.1.1.1' => {
      status: 429, body: { 'error' => 'overage cap reached; raise or remove it in Billing' }
    })
    client = VPNDetection::Client.new(retries: 2)

    error = assert_raises(VPNDetection::Error) { client.lookup('1.1.1.1') }
    assert_equal :quota_exceeded, error.kind
    assert_equal 1, calls.length, 'a spent quota must not be hammered'
  end

  KEYLESS_SPENT = {
    'error' => "this address's quota without an API key is used until it resets; a free key answers on: " \
               'https://app.vpndetection.io/auth/signup?utm_source=api&utm_medium=referral&utm_campaign=keyless-limit'
  }.freeze

  # A lookup with no key past its address's quota: a real socket counts what a stub cannot, and
  # the API's message reaches the caller whole.
  def test_a_keyless_lookup_past_its_quota_is_sent_once_and_says_why
    server = TestServer.new(delay: 0) { |_path, _body| [429, JSON.generate(KEYLESS_SPENT)] }
    client = VPNDetection::Client.new(base_url: server.base_url, retries: 3, cache: false)

    error = assert_raises(VPNDetection::Error) { client.lookup('1.1.1.1') }

    assert_equal ['/1.1.1.1'], server.paths, 'a spent quota is sent once, whatever the retries'
    assert_equal :quota_exceeded, error.kind
    refute error.retryable?
    assert_equal 429, error.status
    assert_equal KEYLESS_SPENT['error'], error.message
  ensure
    server&.stop
  end

  # The batch's whole call: one address with no key, past its address's quota.
  def test_a_batch_past_a_keyless_addresss_quota_is_sent_once_and_says_why
    server = TestServer.new(delay: 0) { |_path, _body| [429, JSON.generate(KEYLESS_SPENT)] }
    client = VPNDetection::Client.new(base_url: server.base_url, retries: 3, cache: false)

    answers = client.lookup_batch(%w[1.1.1.1 8.8.4.4])

    assert_equal ['/batch'], server.paths, 'a spent quota is sent once, whatever the retries'
    assert_equal %w[1.1.1.1 8.8.4.4], answers.keys
    answers.each do |ip, error|
      assert_kind_of VPNDetection::Error, error, ip
      assert_equal :quota_exceeded, error.kind, ip
      refute error.retryable?, ip
      assert_equal KEYLESS_SPENT['error'], error.message, ip
    end
  ensure
    server&.stop
  end

  def test_a_429_carrying_retry_after_is_retried
    calls = []
    Typhoeus.stub(%r{\A#{Regexp.escape(BASE_URL)}/}).and_return(
      [
        lambda { |request|
          calls << request.url
          json_response(429, { 'error' => 'slow down' }, { 'Retry-After' => '0' })
        },
        lambda { |request|
          calls << request.url
          json_response(200, OK_BODY)
        },
      ],
    )
    result = VPNDetection::Client.new(retries: 2).lookup('1.1.1.1')

    assert_equal false, result.is_vpn
    assert_equal 2, calls.length
  end

  def test_a_server_error_is_retried_up_to_the_per_call_limit
    calls = stub_lookups('1.1.1.1' => { status: 500, body: { 'error' => 'lookup failed' } })
    client = VPNDetection::Client.new(retries: 0)

    assert_raises(VPNDetection::Error) { client.lookup('1.1.1.1') }
    assert_equal 1, calls.length, 'the client default of zero retries applies'

    calls.clear
    assert_raises(VPNDetection::Error) { client.lookup('1.1.1.1', retries: 2) }
    assert_equal 3, calls.length, 'a per-call retries override must be honored'
  end

  def test_a_transport_failure_is_a_network_error
    Typhoeus.stub(%r{\A#{Regexp.escape(BASE_URL)}/}).and_return(
      Typhoeus::Response.new(code: 0, return_code: :couldnt_connect, body: ''),
    )
    error = assert_raises(VPNDetection::Error) { VPNDetection::Client.new(retries: 0).lookup('1.1.1.1') }

    assert_equal :network, error.kind
    assert error.retryable?
  end

  UNREADABLE = {
    'an HTML page' => ['<html>gateway</html>', { 'Content-Type' => 'text/html' }],
    'a cut-off body' => ['{"ip":"1.1.1.1","is_v', {}],
    'an empty body' => ['', {}],
    'an array' => ['[]', {}],
    'an object with no member it requires' => ['{}', {}],
    'members of the wrong type' => ['{"ip":5,"is_vpn":"x","results":[],"errors":"x"}', {}],
    'an answer without its ip' => ['{"is_vpn":true}', {}],
  }.freeze

  # Through 5.6.1 an object without `ip` and `is_vpn` came back from a lookup as
  # a Result of nils, and my_entitlement raised the generated model's raw
  # ArgumentError, each after one request.
  def test_a_2xx_that_is_not_its_answer_is_a_retried_server_error
    client = VPNDetection::Client.new(cache: false, retries: 1)
    calls = {
      'lookup' => -> { client.lookup('1.1.1.1') },
      'my_ip' => -> { client.my_ip },
      'my_entitlement' => -> { client.my_entitlement },
    }
    UNREADABLE.each do |name, (body, headers)|
      calls.each do |call_name, call|
        sent = 0
        Typhoeus.stub(%r{\A#{Regexp.escape(BASE_URL)}/}).and_return do
          sent += 1
          json_response(200, body, headers)
        end
        error = assert_raises(VPNDetection::Error, "#{call_name}, #{name}") { call.call }

        assert_equal :server_error, error.kind, "#{call_name}, #{name}: #{error.message}"
        assert_equal 200, error.status, "#{call_name}, #{name}"
        assert_equal 2, sent, "#{call_name}, #{name}: retried"
      ensure
        Typhoeus::Expectation.clear
      end
    end
  end

  # A chunk carrying neither map is unreadable as a whole, so it is retried as
  # one; through 5.6.1 it marked every address at once, with no retry.
  def test_a_batch_chunk_that_is_not_its_answer_is_retried
    UNREADABLE.each do |name, (body, headers)|
      sent = 0
      Typhoeus.stub("#{BASE_URL}/batch").and_return do
        sent += 1
        json_response(200, body, headers)
      end
      answers = VPNDetection::Client.new(cache: false, retries: 1).lookup_batch(%w[1.1.1.1 8.8.8.8])

      answers.each do |ip, answer|
        assert_kind_of VPNDetection::Error, answer, "#{name}, #{ip}"
        assert_equal :server_error, answer.kind, "#{name}, #{ip}"
        assert_equal 200, answer.status, "#{name}, #{ip}"
      end
      assert_equal 2, sent, "#{name}: the chunk was retried"
    ensure
      Typhoeus::Expectation.clear
    end
  end

  # Through 5.6.1 an entry that was not an object escaped the whole batch as a
  # raw TypeError, or came back as a Result of nils.
  def test_a_batch_entry_that_is_not_an_answer_is_that_addresses_error_alone
    body = {
      'results' => {
        '1.1.1.1' => { 'ip' => '1.1.1.1', 'is_vpn' => true },
        '2.2.2.2' => 'x',
        '3.3.3.3' => 5,
        '4.4.4.4' => { 'is_vpn' => true },
      },
      'errors' => { '5.5.5.5' => 7, '6.6.6.6' => { 'status' => 404, 'error' => 'not found' } },
    }
    sent = 0
    Typhoeus.stub("#{BASE_URL}/batch").and_return do
      sent += 1
      json_response(200, body)
    end
    ips = %w[1.1.1.1 2.2.2.2 3.3.3.3 4.4.4.4 5.5.5.5 6.6.6.6 7.7.7.7]
    answers = VPNDetection::Client.new(cache: false, retries: 1).lookup_batch(ips)

    assert_equal true, answers['1.1.1.1'].is_vpn
    %w[2.2.2.2 3.3.3.3 4.4.4.4 5.5.5.5 7.7.7.7].each do |ip|
      assert_kind_of VPNDetection::Error, answers[ip], ip
      assert_equal :server_error, answers[ip].kind, ip
      assert_equal 200, answers[ip].status, ip
    end
    assert_equal :bad_request, answers['6.6.6.6'].kind
    assert_equal 1, sent, 'one unreadable entry does not retry the chunk'
  end

  # An AS as every answer carries it, its country and RPKI status included.
  WHOLE_ASN = {
    'asn' => 15_169, 'name' => 'Google LLC', 'domain' => 'google.com', 'type' => 'hosting',
    'prefix' => '8.8.8.0/24', 'country' => 'US', 'rpki_status' => 'valid'
  }.freeze

  WHOLE_LOCATION = {
    'continent' => 'NA', 'continent_name' => 'North America', 'country' => 'US', 'country_name' => 'United States',
    'timezone' => '', 'currency_code' => '', 'currency_name' => '', 'currency_symbol' => '', 'flag_emoji' => '',
    'flag_unicode' => ''
  }.freeze

  WRONG_TYPED = {
    'a flag of "yes"' => { 'is_hosting' => 'yes' },
    'a flag of 1' => { 'is_tor' => 1 },
    # Not required since 2026.11.28, but served it is a boolean, and never null.
    'is_vpn of null' => { 'is_vpn' => nil },
    'is_vpn of "yes"' => { 'is_vpn' => 'yes' },
    'is_vpn of 1' => { 'is_vpn' => 1 },
    'a detail of "x"' => { 'vpn' => 'x' },
    'a numeric string in a detail' => { 'dcproxy' => { 'provider' => 'p', 'hits' => '3' } },
    'a count as a string' => { 'pubproxy' => { 'entry' => true, 'num_ports' => '3' } },
    'a null protocol' => { 'pubproxy' => { 'entry' => true, 'protocols' => [nil] } },
    'an ip of 5' => { 'ip' => 5 },
    # Through 5.10.0 a detail's date came back as served, whatever it was.
    'a last_seen of "monday"' => { 'vpn' => { 'provider' => 'p', 'last_seen' => 'monday' } },
    'a last_seen on 30 February' => { 'vpn' => { 'provider' => 'p', 'last_seen' => '2026-02-30' } },
    'a last_seen with a time' => { 'tor' => { 'last_seen' => '2026-10-20T10:00:00Z' } },
    # Required from 5.19.0, as the API always sends them.
    'an AS without its country' => { 'asn' => WHOLE_ASN.except('country') },
    'an AS without its RPKI status' => { 'asn' => WHOLE_ASN.except('rpki_status') },
    'an AS with a null country' => { 'asn' => WHOLE_ASN.merge('country' => nil) },
    'an AS with a null RPKI status' => { 'asn' => WHOLE_ASN.merge('rpki_status' => nil) },
    # Not required since 2026.11.26, but served it is a string, and never null.
    'an AS type of 1' => { 'asn' => WHOLE_ASN.merge('type' => 1) },
    'an AS with a null type' => { 'asn' => WHOLE_ASN.merge('type' => nil) },
    # Nor inside any other object a lookup answers: a plan leaves a member out.
    'a null provider' => { 'vpn' => { 'provider' => nil } },
    'a null confidence' => { 'hosting' => { 'provider' => 'p', 'confidence' => nil } },
    'a location of a null city alone' => { 'location' => { 'city' => nil } },
    'a location with a null city' => { 'location' => WHOLE_LOCATION.merge('city' => nil) },
    'a company with a null type' => { 'company' => { 'name' => 'n', 'domain' => 'd', 'type' => nil } },
    'an abuse contact with a null phone' => { 'abuse' => { 'email' => 'e', 'phone' => nil } },
  }.freeze

  # The answer the AS cases above are cut from is read, so their refusal is
  # the missing member's alone.
  def test_an_as_carrying_every_required_member_is_read
    stub_lookups('1.1.1.1' => { body: { 'ip' => '1.1.1.1', 'is_vpn' => false, 'asn' => WHOLE_ASN } })

    assert_equal WHOLE_ASN, VPNDetection::Client.new(cache: false, retries: 0).lookup('1.1.1.1').asn
  end

  # A key past its organization's full answers gets the basics, which the spec stopped requiring
  # `is_vpn` of in 2026.11.28, and the call raises with them: a lookup, my_ip and every batch
  # entry alike carry the answer on the error, where is_vpn reads as absent and never as false, a
  # cached answer says the same, and the entry beside it reads as served.
  def test_an_answer_without_is_vpn_is_read_and_says_it_is_absent
    basics = TestHelper::CORPUS['lookup'].find { |c| c['name'] == 'free-key-basics' }['body']
    ip = basics['ip']
    calls = stub_lookups(ip => { body: basics }, '2.2.2.2' => { body: { 'ip' => '2.2.2.2', 'is_vpn' => true } },
                         'myip' => { body: basics })
    client = VPNDetection::Client.new(retries: 0)
    batch = VPNDetection::Client.new(cache: false, retries: 0).lookup_batch([ip, '2.2.2.2'])

    {
      'a lookup' => assert_raises(VPNDetection::Error) { client.lookup(ip) },
      'my_ip' => assert_raises(VPNDetection::Error) { client.my_ip },
      'a batch entry' => batch[ip],
    }.each do |name, error|
      assert_kind_of VPNDetection::Error, error, name
      result = error.result
      assert_kind_of VPNDetection::Result, result, name
      assert_nil result.is_vpn, "#{name}: absent, not false"
      refute result.included?(:is_vpn), "#{name}: not in the answer"
      assert_equal false, result.vpn?, "#{name}: the predicate reads absent as false"
      refute result.raw.key?('is_vpn'), name
      assert result.cap_reached?, name
    end
    assert_equal true, batch['2.2.2.2'].is_vpn, 'the entry beside it reads as served'

    calls.clear
    again = assert_raises(VPNDetection::Error) { client.lookup(ip) }.result
    assert_empty calls, 'the answer was cached'
    assert_nil again.is_vpn
    refute again.included?(:is_vpn)
  end

  # The free plan's answer carries no `type` for its AS, which the spec stopped requiring in
  # 2026.11.26: it reads, on a lookup, my_ip and a batch entry alike, as absent, and reads as
  # served where a plan carries it.
  def test_an_as_without_its_type_is_read_and_one_with_it_reads_as_served
    without = WHOLE_ASN.except('type')
    plain = { 'ip' => '1.1.1.1', 'is_vpn' => false, 'asn' => without }
    served = { 'ip' => '2.2.2.2', 'is_vpn' => false, 'asn' => WHOLE_ASN }
    stub_lookups('1.1.1.1' => { body: plain }, '2.2.2.2' => { body: served }, 'myip' => { body: plain })
    client = VPNDetection::Client.new(cache: false, retries: 0)

    {
      'a lookup' => client.lookup('1.1.1.1'),
      'my_ip' => client.my_ip,
      'a batch entry' => client.lookup_batch(%w[1.1.1.1]).fetch('1.1.1.1'),
    }.each do |name, result|
      assert_kind_of VPNDetection::Result, result, name
      assert_equal without, result.asn, name
      refute result.asn.key?('type'), "#{name}: the AS's type is absent, not an empty string"
    end
    assert_equal 'hosting', client.lookup('2.2.2.2').asn['type']
  end

  # Through 5.9.0 a member of the wrong type, or a null the spec does not
  # allow, came back from a lookup and my_ip as the answer, after one request:
  # `"is_hosting": "yes"` as "yes", a detail of `"x"` as "x". The entitlement
  # did the same with `"requests": "1"`, read as 1, and `[null]` CIDRs, read as
  # `[""]`. In an entitlement or a database answer, a null in a member the spec
  # does not require still reads as absent.
  def test_a_member_of_the_wrong_type_is_a_retried_server_error
    client = VPNDetection::Client.new(cache: false, retries: 1)
    answers = WRONG_TYPED.to_h do |name, member|
      ["lookup, #{name}", [-> { client.lookup('1.1.1.1') }, { 'ip' => '1.1.1.1', 'is_vpn' => true }.merge(member)]]
    end
    answers['my_ip, a flag of "yes"'] = [-> { client.my_ip }, { 'ip' => '1.1.1.1', 'is_vpn' => true, 'is_relay' => 'yes' }]
    usage = ENTITLEMENT_BODY['usage']
    apikey = ENTITLEMENT_BODY['apikey']
    {
      'requests of "1"' => ENTITLEMENT_BODY.merge('usage' => usage.merge('requests' => '1')),
      'a null CIDR' => ENTITLEMENT_BODY.merge('apikey' => apikey.merge('allowed_cidrs' => [nil])),
      'CIDRs of null' => ENTITLEMENT_BODY.merge('apikey' => apikey.merge('allowed_cidrs' => nil)),
      'a tier of 3' => ENTITLEMENT_BODY.merge('plan' => { 'key' => 'max', 'name' => 'Max', 'tier' => 3 }),
      'a name of 3' => ENTITLEMENT_BODY.merge('plan' => { 'key' => 'max', 'name' => 3, 'tier' => 'max' }),
      'no name' => ENTITLEMENT_BODY.merge('plan' => { 'key' => 'max', 'tier' => 'max' }),
      'a window_start of "10:00"' => ENTITLEMENT_BODY.merge('usage' => usage.merge('window_start' => '10:00')),
      'a window_start with no zone' => ENTITLEMENT_BODY.merge('usage' => usage.merge('window_start' => '2026-09-04T07:00:00')),
    }.each { |name, body| answers["my_entitlement, #{name}"] = [-> { client.my_entitlement }, body] }
    answers.each do |name, (call, body)|
      sent = 0
      Typhoeus.stub(%r{\A#{Regexp.escape(BASE_URL)}/}).and_return do
        sent += 1
        json_response(200, body)
      end
      error = assert_raises(VPNDetection::Error, name) { call.call }

      assert_equal :server_error, error.kind, "#{name}: #{error.message}"
      assert_equal 200, error.status, name
      assert_equal 2, sent, "#{name}: retried"
    ensure
      Typhoeus::Expectation.clear
    end
  end

  # Through 5.9.0 a batch entry of the wrong type came back as a Result, and an
  # error entry whose status was `"400"` as an error of no known kind.
  def test_a_batch_entry_of_the_wrong_type_is_that_addresses_error_alone
    results = WRONG_TYPED.values.each_with_index.to_h do |member, i|
      ["9.9.9.#{i + 1}", { 'ip' => "9.9.9.#{i + 1}", 'is_vpn' => true }.merge(member)]
    end
    results['1.1.1.1'] = { 'ip' => '1.1.1.1', 'is_vpn' => false, 'pubproxy' => {} }
    errors = { '2.2.2.2' => { 'status' => '400', 'error' => 'bad' }, '3.3.3.3' => { 'status' => 400, 'error' => nil } }
    sent = 0
    Typhoeus.stub("#{BASE_URL}/batch").and_return do
      sent += 1
      json_response(200, { 'results' => results, 'errors' => errors })
    end
    answers = VPNDetection::Client.new(cache: false, retries: 1).lookup_batch(results.keys + errors.keys)

    assert_equal false, answers['1.1.1.1'].is_vpn
    (results.keys - ['1.1.1.1'] + errors.keys).each do |ip|
      assert_kind_of VPNDetection::Error, answers[ip], ip
      assert_equal :server_error, answers[ip].kind, ip
      assert_equal 200, answers[ip].status, ip
    end
    assert_equal 1, sent, 'one unreadable entry does not retry the chunk'
  end

  # Transport::REQUIRED is the spec's `required` for every model a lookup, a
  # batch, the entitlement or a database call reads, and the null check stands
  # on no list entry or map value being nullable there. NEVER_NULL names every
  # object a lookup answers, or a re-pin's new one would take a null as absent.
  def test_the_required_members_are_the_specs
    spec = YAML.safe_load_file(File.expand_path('../spec/openapi.yaml', __dir__))
    inline = ->(path) { spec.dig('paths', path, 'get', 'responses', '200', 'content', 'application/json', 'schema') }
    schemas = spec.dig('components', 'schemas').merge(
      'DatabaseList' => inline.call('/api/v1/database/list'),
      'DownloadList' => inline.call('/api/v1/database/downloads'),
      'DatabaseChecksumsResponse' => inline.call('/api/v1/database/checksum'),
    )
    read = []
    walk = lambda do |type|
      name = type.to_s[/\w+>*\z/].delete('>')
      model = VPNDetection.const_get(name) if VPNDetection.const_defined?(name)
      next unless model.respond_to?(:openapi_types) && !read.include?(name)

      read << name
      model.openapi_types.each_value { |member| walk.call(member) }
    end
    walk.call('LookupResponse')
    assert_equal read.sort, VPNDetection::Transport::NEVER_NULL.keys.sort
    %w[BatchLookupError Entitlement DatabaseList DatabaseMetadata DatabaseChecksumsResponse
       DownloadList].each { |root| walk.call(root) }

    assert_equal read.sort, VPNDetection::Transport::REQUIRED.keys.sort
    VPNDetection::Transport::REQUIRED.each do |name, members|
      schema = schemas.fetch(name)

      assert_equal schema.fetch('required', []).sort, members.map(&:to_s).sort, name
      VPNDetection::Transport::NEVER_NULL.fetch(name, []).each do |member|
        assert_includes schema.fetch('properties').keys, member.to_s, "#{name}.#{member}"
        refute_includes members, member, "#{name}.#{member} is required"
      end
      schema.fetch('properties').each do |member, property|
        [property['items'], property['additionalProperties'], property.dig('additionalProperties', 'items')].compact.each do |inner|
          refute inner['nullable'], "#{name}.#{member}: a nullable entry"
        end
      end
    end
  end

  # Seconds as digits, or an HTTP date in any of its three forms, and nothing
  # else: through 5.6.1 `Float()` read `0x10` as 16 s, `1_0` as 10 s and `1e3`
  # as 1000 s.
  def test_a_retry_after_is_digits_or_an_http_date
    at = Time.now.utc + 1
    {
      '0x10' => :quota_exceeded, '1_0' => :quota_exceeded, '1e3' => :quota_exceeded, '1e400' => :quota_exceeded,
      '1.5' => :quota_exceeded, '+1' => :quota_exceeded, '-1' => :quota_exceeded, 'tomorrow' => :quota_exceeded,
      '0' => :rate_limited, '120' => :rate_limited, at.httpdate => :rate_limited,
      at.strftime('%A, %d-%b-%y %H:%M:%S GMT') => :rate_limited,
      at.strftime('%a %b %e %H:%M:%S %Y') => :rate_limited,
    }.each do |value, kind|
      stub_lookups('1.1.1.1' => { status: 429, body: { 'error' => 'slow down' }, headers: { 'Retry-After' => value } })
      error = assert_raises(VPNDetection::Error, value) { VPNDetection::Client.new(retries: 0).lookup('1.1.1.1') }

      assert_equal kind, error.kind, "Retry-After #{value.inspect}"
    ensure
      Typhoeus::Expectation.clear
    end
  end

  def test_a_cached_answer_expires_with_its_ttl
    calls = stub_lookups('1.1.1.1' => { body: OK_BODY })
    client = VPNDetection::Client.new(cache_ttl: 0.05)

    client.lookup('1.1.1.1')
    client.lookup('1.1.1.1')
    assert_equal 1, calls.length

    sleep 0.1
    client.lookup('1.1.1.1')
    assert_equal 2, calls.length
  end

  def test_a_batch_reaches_the_concurrency_it_was_given
    server = TestServer.new(delay: 0.05)
    client = VPNDetection::Client.new(base_url: server.base_url, concurrency: 2, cache: false)
    # Enough addresses for nine chunks of the batch endpoint's 1000, so a
    # concurrency of eight has something to bound: one request per chunk, and
    # only the chunks overlap.
    addresses = (0...8001).map { |n| "9.#{1 + (n / 65536)}.#{(n / 256) % 256}.#{n % 256}" }

    client.lookup_batch(addresses)
    assert_equal 2, server.peak, 'the client setting bounds a batch that does not override it'

    per_call = TestServer.new(delay: 0.05)
    VPNDetection::Client.new(base_url: per_call.base_url, concurrency: 2, cache: false)
                        .lookup_batch(addresses, concurrency: 8)
    assert_equal 8, per_call.peak, 'a per-call concurrency must widen the batch, not be swallowed'
  ensure
    server&.stop
    per_call&.stop
  end

  def test_a_batch_honors_a_per_call_retries_override
    attempts = Hash.new(0)
    server = TestServer.new(delay: 0.0) do |path, body|
      attempts[path] += 1
      if attempts[path] < 3
        [500, '{"error":"lookup failed"}']
      else
        [200, TestServer.batch_body(body, is_vpn: true)]
      end
    end
    client = VPNDetection::Client.new(base_url: server.base_url, retries: 0, cache: false)

    assert_kind_of VPNDetection::Error, client.lookup_batch(['203.0.114.50'])['203.0.114.50']
    got = client.lookup_batch(['203.0.114.51'], retries: 2)['203.0.114.51']
    assert_equal true, got.is_vpn
  ensure
    server&.stop
  end

  # The per-call bound is set BELOW the client's against a server that stalls
  # past both, so a call that ignored it would wait out the client's bound
  # instead, and the elapsed time says which one fired.
  def test_a_per_call_timeout_below_the_clients_is_the_one_that_fires
    server = TestServer.new(delay: 8)
    client = VPNDetection::Client.new(base_url: server.base_url, timeout: 4, retries: 0, cache: false)
    calls = {
      lookup: -> { client.lookup('1.1.1.1', timeout: 0.3) },
      my_ip: -> { client.my_ip(timeout: 0.3) },
      my_entitlement: -> { client.my_entitlement(timeout: 0.3) },
      lookup_batch: -> { client.lookup_batch(['1.1.1.1'], timeout: 0.3)['1.1.1.1'] },
    }

    calls.each do |name, call|
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      error = begin
        call.call
      rescue VPNDetection::Error => e
        e
      end
      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started

      assert_kind_of VPNDetection::Error, error, name
      assert_equal :network, error.kind, name
      assert error.retryable?, "#{name}: a timeout is a transport failure, and worth retrying"
      assert_operator elapsed, :<, 2, "#{name}: the client's 4s bound fired rather than the per-call one"
    end
  ensure
    server&.stop
  end

  # No cap on what one call accepts: chunking to the endpoint's 1000 is the
  # client's job, so 2,500 addresses are three requests rather than an error.
  def test_a_batch_of_2500_addresses_is_three_requests_and_one_answer_each
    addresses = (0...2500).map { |n| "9.1.#{n / 256}.#{n % 256}" }
    lock = Mutex.new
    sizes = []
    server = TestServer.new(delay: 0) do |_path, body|
      lock.synchronize { sizes << JSON.parse(body)['ips'].length }
      [200, TestServer.batch_body(body)]
    end

    got = VPNDetection::Client.new(base_url: server.base_url, cache: false).lookup_batch(addresses)

    assert_equal ['/batch'] * 3, server.paths
    assert_equal [500, 1000, 1000], sizes.sort
    assert_equal addresses, got.keys
    addresses.each { |ip| assert_equal ip, got[ip].ip, "#{ip} should be answered for itself" }
  ensure
    server&.stop
  end

  # A hydra that may run nothing never finishes, so a concurrency that is not a
  # whole count from 1 is the caller's mistake to hear about at once. Through
  # 5.11.3 the client took any value and only its batches refused it, a
  # per-call 1.5 ran as 1, and Infinity and a Complex escaped as a raw
  # FloatDomainError and NoMethodError.
  def test_a_concurrency_that_is_not_an_integer_from_one_is_refused_where_it_is_set
    calls = stub_lookups('8.8.8.8' => { body: OK_BODY.merge('ip' => '8.8.8.8') })
    client = VPNDetection::Client.new
    client.lookup('8.8.8.8')
    calls.clear

    [0, -1, 0.5, 1.5, 2.0, Float::NAN, Float::INFINITY, Rational(3, 2), Complex(2, 0), '2', '', nil,
     Object.new].each do |limit|
      assert_raises(ArgumentError, "client concurrency #{limit.inspect}") do
        VPNDetection::Client.new(concurrency: limit)
      end
      next if limit.nil?

      {
        'a batch' => ['9.9.9.9'],
        'a batch of a bogon' => ['10.0.0.1'],
        'a batch of a cached address' => ['8.8.8.8'],
      }.each do |name, ips|
        error = assert_raises(VPNDetection::Error, "#{name}, concurrency #{limit.inspect}") do
          client.lookup_batch(ips, concurrency: limit)
        end
        assert_equal :bad_request, error.kind, "#{name}, concurrency #{limit.inspect}"
        refute error.retryable?
      end
    end
    assert_empty calls, 'no refused concurrency reached the network'
  end

  # Checked before the bogon and the cache, or a bad value would be refused only
  # when a request happened to be needed (measured on 5.4.1: a bogon, a cached
  # address and a batch of both took NaN, -1 and '30' without a word).
  def test_every_lookup_refuses_a_timeout_curl_cannot_hold_before_any_request
    calls = stub_lookups('8.8.8.8' => { body: OK_BODY.merge('ip' => '8.8.8.8') })
    client = VPNDetection::Client.new
    client.lookup('8.8.8.8')
    calls.clear

    [-1, Float::NAN, 2_147_484, '30'].each do |value|
      {
        'a bogon' => -> { client.lookup('10.0.0.1', timeout: value) },
        'a cached address' => -> { client.lookup('8.8.8.8', timeout: value) },
        'an address to look up' => -> { client.lookup('9.9.9.9', timeout: value) },
        'a batch' => -> { client.lookup_batch(['10.0.0.1', '8.8.8.8', '9.9.9.9'], timeout: value) },
        'a batch answered locally' => -> { client.lookup_batch(['10.0.0.1', '8.8.8.8'], timeout: value) },
        'my_ip' => -> { client.my_ip(timeout: value) },
        'my_entitlement' => -> { client.my_entitlement(timeout: value) },
      }.each do |name, call|
        assert_raises(ArgumentError, "#{name}, timeout #{value.inspect}") { call.call }
      end
    end
    assert_empty calls, 'no refused timeout reached the network'
  end

  # libcurl takes at most 2147483 s (INT_MAX / 1000) and Typhoeus rounds a fraction
  # UP, so a bound of 2147483.001 reached it as 2147484 and every call failed with
  # a raw Ethon::Errors::SetOption, though the check let through anything up to
  # 2**31 - 1 ms (measured on 5.23.0). A stub answers before curl is handed an
  # option, so the longest bound is proved on a real socket.
  def test_the_longest_timeout_is_the_longest_one_curl_takes
    server = TestServer.new(delay: 0)
    options = { base_url: server.base_url, cache: false, retries: 0 }
    [2_147_483.001, 2_147_483.5, 2_147_483.647, 2_147_484].each do |value|
      assert_raises(ArgumentError, "client #{value}") { VPNDetection::Client.new(**options, timeout: value) }
      client = VPNDetection::Client.new(**options)
      assert_raises(ArgumentError, "per call #{value}") { client.lookup('8.8.8.8', timeout: value) }
      assert_raises(ArgumentError, "batch #{value}") { client.lookup_batch(['8.8.8.8', '9.9.9.9'], timeout: value) }
    end
    assert_empty server.paths, 'no refused timeout reached the network'

    [2_147_483, 2_147_483.0].each do |value|
      assert_equal '8.8.8.8', VPNDetection::Client.new(**options, timeout: value).lookup('8.8.8.8').ip, "client #{value}"
      client = VPNDetection::Client.new(**options)
      assert_equal '8.8.8.8', client.lookup('8.8.8.8', timeout: value).ip, "per call #{value}"
      assert_equal %w[8.8.8.8 9.9.9.9], client.lookup_batch(%w[8.8.8.8 9.9.9.9], timeout: value).keys, "batch #{value}"
    end
    assert_equal 2_147_483, VPNDetection::Transport::LONGEST_TIMEOUT
  ensure
    server&.stop
  end

  # Through 5.11.2 any value was taken: -1 and NaN read as no retries, 1.5 as
  # two, Infinity retried a failing call for good, a String or nil raised a raw
  # ArgumentError out of the failing call, and a bogon answered it per call.
  def test_a_retry_count_is_refused_where_it_is_set
    calls = stub_lookups('8.8.8.8' => { body: OK_BODY.merge('ip' => '8.8.8.8') })
    client = VPNDetection::Client.new
    client.lookup('8.8.8.8')
    calls.clear

    [-1, Float::NAN, 1.5, Float::INFINITY, '2', true].each do |value|
      assert_raises(ArgumentError, "Client.new, retries #{value.inspect}") { VPNDetection::Client.new(retries: value) }
      assert_raises(ArgumentError, "the middleware, retries #{value.inspect}") do
        VPNDetection::Middleware::Core.new(->(_) {}, client: client, retries: value)
      end
      {
        'a bogon' => -> { client.lookup('10.0.0.1', retries: value) },
        'a cached address' => -> { client.lookup('8.8.8.8', retries: value) },
        'an address to look up' => -> { client.lookup('9.9.9.9', retries: value) },
        'a batch' => -> { client.lookup_batch(['10.0.0.1', '8.8.8.8', '9.9.9.9'], retries: value) },
        'a batch answered locally' => -> { client.lookup_batch(['10.0.0.1', '8.8.8.8'], retries: value) },
        'my_ip' => -> { client.my_ip(retries: value) },
        'my_entitlement' => -> { client.my_entitlement(retries: value) },
      }.each do |name, call|
        assert_raises(ArgumentError, "#{name}, retries #{value.inspect}") { call.call }
      end
    end
    assert_raises(ArgumentError, 'Client.new, retries nil') { VPNDetection::Client.new(retries: nil) }
    assert_empty calls, 'no refused count reached the network'
    assert_equal '8.8.8.8', client.lookup('8.8.8.8', retries: nil).ip, 'nil per call is the client default'
  end

  # A chunk's retry waits on the same bound as a single call's (measured on
  # 5.4.1: 2147484 held the batch, and 9223372036854775807 and 1e400 raised a
  # raw RangeError out of `sleep`). 1e400 is not seconds from 5.6.2.
  def test_a_batch_waits_out_a_retry_after_past_the_bound_on_the_backoff
    ['2147484', '9223372036854775807', '1' + ('0' * 400)].each do |value|
      Typhoeus.stub("#{BASE_URL}/batch").and_return(
        [json_response(429, { 'error' => 'slow down' }, 'Retry-After' => value),
         json_response(200, { 'results' => { '9.9.9.9' => OK_BODY.merge('ip' => '9.9.9.9') }, 'errors' => {} })],
      )
      worker = Thread.new { VPNDetection::Client.new(retries: 1).lookup_batch(['9.9.9.9']) }
      worker.report_on_exception = false

      assert worker.join(5), "Retry-After #{value}: the batch waited on the header"
      assert_equal '9.9.9.9', worker.value['9.9.9.9'].ip, "Retry-After #{value}: the retry succeeded"
    ensure
      worker&.kill
      Typhoeus::Expectation.clear
    end
  end

  def test_the_default_timeout_is_thirty_seconds_per_attempt
    transport = VPNDetection::Client.new.instance_variable_get(:@transport)

    assert_equal 30, transport.config.timeout
  end

  # The bound must cover the BODY: a limit that stops at the response head lets a
  # body stalled after its headers run for as long as the server likes.
  def test_a_body_stalled_after_its_headers_is_bounded
    assert_body_bounded(stall: 8)
  end

  # A byte every 20 ms never leaves one read waiting long, so only a bound on the
  # whole attempt ends it.
  def test_a_body_trickled_a_byte_at_a_time_is_bounded
    assert_body_bounded(trickle: 0.02)
  end

  # A key of blanks alone is no key: through 5.10.1 `'   '` and a tab went out
  # as `Authorization: Bearer`.
  def test_a_keyless_client_presents_no_credential_at_all
    [nil, '', '   ', "\t", " \n"].each do |api_key|
      config = VPNDetection::Transport::Config.new(api_key: api_key)
      request = VPNDetection::Transport.new(config).lookup_request('1.1.1.1')

      # The generated Configuration would apply all three schemes at once, and an
      # empty `Authorization: Bearer ` is a credential nobody gave.
      refute request.options[:headers].key?('Authorization'), api_key.inspect
      refute request.options[:headers].key?('X-Api-Key')
      assert_empty request.options[:params]
    end
  end

  def test_a_key_is_sent_without_the_blanks_around_it
    config = VPNDetection::Transport::Config.new(api_key: " secret\n")
    request = VPNDetection::Transport.new(config).lookup_request('1.1.1.1')

    assert_equal 'Bearer secret', request.options[:headers]['Authorization']
  end

  # Through 5.10.1 curl sent a control character on: a key ending in a CR LF and
  # `X-Injected: 1` put that header on the wire.
  def test_a_key_with_a_control_character_is_refused_where_it_is_set
    ["k\r\nX-Injected: 1", "k\ny", "k\u0000y", "k\ty", "k\u007fy", "k\u0085y"].each do |api_key|
      error = assert_raises(ArgumentError, api_key.inspect) { VPNDetection::Client.new(api_key: api_key) }

      refute_includes error.message, api_key, 'the key is a secret'
    end
  end

  def test_an_api_key_is_presented_as_a_bearer_token
    config = VPNDetection::Transport::Config.new(api_key: 'secret')
    request = VPNDetection::Transport.new(config).lookup_request('1.1.1.1')

    assert_equal 'Bearer secret', request.options[:headers]['Authorization']
    assert_match %r{\Avpndetection-ruby/}, request.options[:headers]['User-Agent']
  end

  def test_no_request_this_library_builds_follows_a_redirect
    request = VPNDetection::Transport.new(VPNDetection::Transport::Config.new).lookup_request('1.1.1.1')

    assert_equal false, request.options[:followlocation],
                 'the generated client always follows, which would download a whole dataset'
  end

  def test_the_batch_builds_the_same_lookup_url_as_the_generated_api
    transport = VPNDetection::Transport.new(VPNDetection::Transport::Config.new)
    capturing = Class.new(VPNDetection::Transport) do
      attr_reader :captured_path

      def call_api(_method, path, _opts = {})
        @captured_path = path
        [nil, nil, nil]
      end
    end.new(VPNDetection::Transport::Config.new)

    %w[45.83.91.1 2606:4700:4700::1111].each do |ip|
      VPNDetection::LookupWireApi.new(capturing).lookup_ip(ip)
      built = transport.lookup_request(ip).base_url.delete_prefix(VPNDetection::DEFAULT_BASE_URL)
      assert_equal capturing.captured_path, built, "#{ip}: the hand-built path drifted from the generated one"
    end

    VPNDetection::LookupWireApi.new(capturing).lookup_batch(VPNDetection::BatchLookupRequest.new(ips: ['1.1.1.1']))
    built = transport.batch_request(['1.1.1.1']).base_url.delete_prefix(VPNDetection::DEFAULT_BASE_URL)
    assert_equal capturing.captured_path, built, 'the hand-built batch path drifted from the generated one'
  end
  ENTITLEMENT_BODY = {
    'org_id' => '85bb51e4-2eb6-4a31-8e4d-02ba8b98fe61',
    'apikey' => {
      'id' => '0ab424cc-7619-4dad-b027-afacdc2cedb0',
      'expires' => nil,
      'allowed_cidrs' => [],
    },
    'plan' => { 'key' => 'max', 'name' => 'Max', 'tier' => 'max' },
    'usage' => {
      'requests' => 580,
      'quota' => 5_000_000,
      'hard_limit' => nil,
      'window_start' => '2026-09-04T07:00:00Z',
      'window_end' => '2026-10-04T07:00:00Z',
    },
  }.freeze

  def test_my_ip_classifies_the_calling_address
    stub_lookups('myip' => { body: { 'ip' => '45.83.91.1', 'is_vpn' => true } })
    result = VPNDetection::Client.new.my_ip

    assert_equal '45.83.91.1', result.ip
    assert result.is_vpn
  end

  def test_my_ip_is_not_cached
    # The cache is keyed by address, and which address this is IS the question.
    calls = stub_lookups('myip' => { body: { 'ip' => '45.83.91.1', 'is_vpn' => true } })
    client = VPNDetection::Client.new
    client.my_ip
    client.my_ip

    assert_equal 2, calls.length
  end

  def test_my_entitlement_reports_the_plan_and_the_usage
    stub_lookups('api/v1/entitlement' => { body: ENTITLEMENT_BODY })
    ent = VPNDetection::Client.new.my_entitlement

    assert_equal 'max', ent.plan.key
    assert_equal 'Max', ent.plan.name
    assert_equal 'max', ent.plan.tier
    assert_equal 580, ent.usage.requests
    assert_equal 5_000_000, ent.usage.quota
    # Null means NEVER stop, which is not the same as a limit of zero.
    assert_nil ent.usage.hard_limit
    assert_empty ent.apikey.allowed_cidrs
  end

  # RFC 3339 lets a date-time's T and Z be lowercase; through 5.11.1 one failed the call.
  def test_my_entitlement_reads_a_lowercase_t_or_z
    usage = ENTITLEMENT_BODY['usage'].merge('window_start' => '2026-09-04t07:00:00Z', 'window_end' => '2026-10-04T07:00:00z')
    apikey = ENTITLEMENT_BODY['apikey'].merge('expires' => '2027-01-01t00:00:00.5z')
    stub_lookups('api/v1/entitlement' => { body: ENTITLEMENT_BODY.merge('usage' => usage, 'apikey' => apikey) })
    ent = VPNDetection::Client.new.my_entitlement

    assert_equal '2026-09-04T07:00:00Z', ent.usage.window_start.utc.iso8601
    assert_equal '2026-10-04T07:00:00Z', ent.usage.window_end.utc.iso8601
    assert_equal '2027-01-01T00:00:00.500Z', ent.apikey.expires.utc.iso8601(3)
  end

  def test_my_entitlement_is_not_cached
    # The whole point is what has been spent.
    calls = stub_lookups('api/v1/entitlement' => { body: ENTITLEMENT_BODY })
    client = VPNDetection::Client.new
    client.my_entitlement
    client.my_entitlement

    assert_equal 2, calls.length
  end

  def test_my_entitlement_surfaces_an_unauthorized_key
    stub_lookups('api/v1/entitlement' => { status: 401, body: { 'error' => 'invalid API key' } })
    client = VPNDetection::Client.new(retries: 0)

    assert_raises(VPNDetection::Error) { client.my_entitlement }
  end

  # 5.4.2 sent one request per calling thread: twenty threads looking up one
  # address were twenty requests. The server holds each answer, so the calls
  # genuinely overlap.
  def test_concurrent_misses_for_one_address_share_one_request
    server = TestServer.new(delay: 0.2)
    client = VPNDetection::Client.new(base_url: server.base_url)

    results = Array.new(20) { Thread.new { client.lookup('9.9.9.1') } }.map(&:value)

    assert_equal ['/9.9.9.1'], server.paths, 'twenty concurrent lookups of one address send one request'
    assert_equal 20, results.count { |r| r.ip == '9.9.9.1' }, 'and every caller gets its answer'
  ensure
    server&.stop
  end

  def test_a_batch_and_a_lookup_share_an_address_in_flight_both_ways
    batches = []
    server = TestServer.new(delay: 0.2) do |path, body|
      if path == '/batch'
        batches << JSON.parse(body).fetch('ips').sort
        [200, TestServer.batch_body(body)]
      else
        [200, JSON.generate({ 'ip' => path[1..], 'is_vpn' => false })]
      end
    end
    client = VPNDetection::Client.new(base_url: server.base_url)

    single = Thread.new { client.lookup('9.9.9.2') }
    sleep 0.05
    batch = client.lookup_batch(['9.9.9.2', '9.9.9.3'])
    assert_equal ['/9.9.9.2', '/batch'], server.paths.sort, 'the lookup and the batch each sent once'
    assert_equal [['9.9.9.3']], batches, 'the batch left out the address the lookup was fetching'
    assert_same single.value, batch['9.9.9.2'], "and took the lookup's answer for it"

    first = Thread.new { client.lookup_batch(['9.9.9.4', '9.9.9.5']) }
    sleep 0.05
    late = client.lookup('9.9.9.5')
    assert_equal 1, server.paths.count('/batch') - 1, 'a lookup of an address a batch is fetching sends nothing'
    assert_equal 3, server.paths.size
    assert_same first.value['9.9.9.5'], late, "and takes the batch's answer"
  ensure
    server&.stop
  end

  # A failure reaches every waiter and is cached for none; a leader that never
  # finishes leaves its waiters to ask again; and a client without a cache,
  # where every lookup is served, shares nothing.
  def test_a_shared_request_fails_every_waiter_and_a_dead_leader_fails_none
    server = TestServer.new(delay: 0.2) do |path, _body|
      path == '/9.9.9.9' ? [500, JSON.generate({ 'error' => 'boom' })] : [200, JSON.generate({ 'ip' => path[1..], 'is_vpn' => false })]
    end
    client = VPNDetection::Client.new(base_url: server.base_url, retries: 0)

    outcomes = Array.new(5) do
      Thread.new do
        client.lookup('9.9.9.9')
        :returned
      rescue VPNDetection::Error => e
        e
      end
    end.map(&:value)
    assert_equal ['/9.9.9.9'], server.paths, 'five concurrent lookups of a failing address send one request'
    assert_equal 5, outcomes.count { |o| o.is_a?(VPNDetection::Error) && o.kind == :server_error },
                 'and all five raise its error'
    assert_raises(VPNDetection::Error) { client.lookup('9.9.9.9') }
    assert_equal 2, server.paths.size, 'the failure was not cached'

    leader = Thread.new { client.lookup('9.9.9.7') }
    sleep 0.05
    waiter = Thread.new { client.lookup('9.9.9.7') }
    sleep 0.05
    leader.kill
    assert waiter.join(5), 'a waiter whose leader died was left waiting'
    assert_equal '9.9.9.7', waiter.value.ip, 'a waiter whose leader died asks again'
    assert_equal 2, server.paths.count('/9.9.9.7')

    uncached = VPNDetection::Client.new(base_url: server.base_url, cache: false)
    Array.new(5) { Thread.new { uncached.lookup('9.9.9.6') } }.each(&:join)
    assert_equal 5, server.paths.count('/9.9.9.6'), 'a client with no cache shares nothing'
  ensure
    server&.stop
  end

  private

  # Each call's per-call bound (0.3 s) fires first, then a call with no override
  # waits for the client's own (1 s), and the elapsed time says which one fired.
  def assert_body_bounded(pace)
    padded = "#{JSON.generate({ 'ip' => '1.1.1.1', 'is_vpn' => false })}#{' ' * 400}"
    server = TestServer.new(delay: 0) { |_path, _body| [200, padded, {}, pace] }
    client = VPNDetection::Client.new(base_url: server.base_url, timeout: 1, retries: 0, cache: false)
    per_call = {
      lookup: -> { client.lookup('1.1.1.1', timeout: 0.3) },
      lookup_batch: -> { client.lookup_batch(['1.1.1.1'], timeout: 0.3)['1.1.1.1'] },
      oauth_exchange: -> { client.oauth.exchange_device_code('cli', 'mo_dc_x', timeout: 0.3) },
      database_list: -> { client.database.list(timeout: 0.3) },
      database_metadata: -> { client.database.metadata('cdn_ip_v1', timeout: 0.3) },
      database_checksums: -> { client.database.checksums('cdn_ip_v1', 'mmdb', timeout: 0.3) },
      database_downloads: -> { client.database.downloads(limit: 5, timeout: 0.3) },
      # Minting a link is an ordinary JSON call, so it takes the bound; the
      # transfer that link is for is the one that must not.
      database_download_url: -> { client.database.download_url('cdn_ip_v1', 'mmdb', timeout: 0.3) },
    }
    client_bound = {
      my_entitlement: -> { client.my_entitlement },
      database_list: -> { client.database.list },
      database_downloads: -> { client.database.downloads(limit: 5) },
      oauth_metadata: -> { client.oauth.metadata },
    }

    per_call.each { |name, call| assert_times_out(name, call, 0.25..0.9) }
    client_bound.each { |name, call| assert_times_out(name, call, 0.9..2.5) }
  ensure
    server&.stop
  end

  def assert_times_out(name, call, window)
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    error = begin
      call.call
    rescue VPNDetection::Error => e
      e
    end
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started

    assert_kind_of VPNDetection::Error, error, name
    assert_equal :network, error.kind, "#{name}: #{error.message}"
    assert error.retryable?, "#{name}: a timeout is a transport failure, and worth retrying"
    assert_includes window, elapsed, "#{name} settled after #{elapsed.round(2)}s"
  end
end
