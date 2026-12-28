# frozen_string_literal: true

# Asserts the shared conformance corpus that every VPNDetection SDK asserts.
#
# The corpus is generated into testdata/ and is identical across languages, so a
# behaviour that drifts here fails here rather than surfacing as two client
# libraries quietly disagreeing about the same address.

require_relative 'test_helper'

class ConformanceTest < Minitest::Test
  include TestHelper

  # The keys of a lookup case's `expect` that say how to read the rest.
  EXPECT_KEYS = %w[ip isBogon present absent emptyPresent raises heldAbsent].freeze

  # The keys of a lookup case's `expect` that each give one member's whole value.
  EXPECT_VALUES = %w[
    vpn hosting dcproxy ispproxy pubproxy bot location asn carrier satellite ssh smtp web dns_resolver bittorrent
    company abuse hostname resproxy mobproxy
  ].freeze

  # The members `bogonResponse` gives a whole value for.
  BOGON_VALUES = %w[location asn web hostname company abuse].freeze

  def setup
    # Anything not stubbed raises instead of reaching the network, so a test
    # that claims no request was made cannot pass by accident.
    Typhoeus::Config.block_connection = true
  end

  def teardown
    Typhoeus::Config.block_connection = false
    Typhoeus::Expectation.clear
  end

  def test_bogon_matches_the_canonical_ranges
    CORPUS['isBogon'].each do |c|
      assert_equal c['expect'], VPNDetection.bogon?(c['ip']), "#{c['ip']} (#{c['why']})"
    end
  end

  # A server listening on :: sees every IPv4 visitor as ::ffff:a.b.c.d. Read
  # whole that is inside ::ffff:0:0/96, so an SDK that did not unmap answered
  # each one locally as a bogon and never asked.
  def test_an_ipv4_mapped_address_is_the_ipv4_address_it_carries
    CORPUS['ipv4Mapped'].each do |c|
      ip = c['ip']
      carries = c['carries']
      assert_equal c['expect'], VPNDetection.bogon?(ip), "#{ip}: bogon? (#{c['why']})"

      Typhoeus::Expectation.clear
      routes = { carries => { body: { 'ip' => carries, 'is_vpn' => true } } }
      calls = stub_lookups(routes)
      client = VPNDetection::Client.new
      result = client.lookup(ip)
      assert_equal carries, result.ip, "#{ip}: the answer names #{carries}"
      if c['expect']
        assert result.bogon?, "#{ip}: answered locally"
        assert_empty calls, "#{ip}: with no request"
        next
      end
      assert_equal ["#{BASE_URL}/#{carries}"], calls, "#{ip}: sent as #{carries}"
      client.lookup(carries)
      assert_equal 1, calls.length, "#{ip}: a lookup of #{carries} is then a cache hit"

      # The mapped form alone: asked beside its plain form, a batch that sent
      # the address as given would still have been answered for the plain one.
      Typhoeus::Expectation.clear
      sent = []
      Typhoeus.stub("#{BASE_URL}/batch").and_return do |request|
        sent.concat(JSON.parse(request.options[:body].to_s).fetch('ips', []))
        batch_response(routes, request.options[:body])
      end
      answers = VPNDetection::Client.new(retries: 0).lookup_batch([ip])
      assert_equal [ip], answers.keys, "#{ip}: a batch keys the answer as asked"
      answer = answers[ip]
      assert_equal carries, (answer.respond_to?(:ip) ? answer.ip : nil), "#{ip}: and answers it as #{carries}"
      assert_equal [carries], sent, "#{ip}: the batch sent #{carries} alone"
    end
  end

  def test_a_bogon_is_answered_locally_in_the_widest_shape
    calls = stub_lookups({})
    result = VPNDetection::Client.new.lookup('10.0.0.1')

    assert result.bogon?
    assert_equal '10.0.0.1', result.ip
    CORPUS['bogonResponse']['flagsFalse'].each do |flag|
      assert_equal false, result.public_send(flag), "#{flag} must be present and false"
      assert result.included?(flag), "#{flag} must be present"
    end
    CORPUS['bogonResponse']['emptyObjects'].each do |detail|
      assert_equal({}, result.public_send(detail), "#{detail} must be present and empty")
    end
    BOGON_VALUES.each do |member|
      assert CORPUS['bogonResponse'].key?(member), "the corpus's bogon gives #{member}"
      assert result.included?(member), "#{member} must be present"
      assert_equal CORPUS['bogonResponse'][member], result.public_send(member), member
    end
    assert_empty calls, 'a bogon must not reach the network'
  end

  def test_lookup_preserves_absent_versus_false_across_every_plan_shape
    CORPUS['lookup'].each do |c|
      body = c['body']
      stub_lookups(body['ip'] => { status: c['status'], body: body })
      client = VPNDetection::Client.new
      result =
        if (raises = c['expect']['raises'])
          # A capped answer raises, with itself as the error's result, so a catch still has the basics.
          error = assert_raises(VPNDetection::Error, "#{c['name']}: raises") { client.lookup(body['ip']) }
          assert_equal raises['kind'], error.kind.to_s, "#{c['name']}: kind"
          assert_equal raises['retryable'], error.retryable?, "#{c['name']}: retryable"
          assert_equal raises['status'], error.status, "#{c['name']}: status"
          assert_kind_of VPNDetection::Result, error.result, "#{c['name']}: the error carries the answer"
          error.result
        else
          client.lookup(body['ip'])
        end

      assert_equal c['expect']['ip'], result.ip, c['name']
      assert_equal c['expect']['isBogon'], result.bogon?, c['name']

      (c['expect']['present'] || {}).each do |field, value|
        assert_equal value, result.public_send(field), "#{c['name']}: #{field} should be #{value}"
        assert result.included?(field), "#{c['name']}: #{field} should be included"
        assert_equal value, result.public_send(predicate_for(field)), "#{c['name']}: #{field} predicate"
      end
      (c['expect']['absent'] || []).each do |field|
        assert_nil result.public_send(field), "#{c['name']}: #{field} must be ABSENT, not false"
        refute result.included?(field), "#{c['name']}: #{field} must not be reported as included"
        next unless field.start_with?('is_')

        # A predicate coalesces absent to false rather than passing nil on, so
        # `if result.hosting?` is never a three-way question.
        assert_equal false, result.public_send(predicate_for(field)),
                     "#{c['name']}: #{predicate_for(field)} must answer false, never nil"
      end
      (c['expect']['emptyPresent'] || []).each do |field|
        assert_equal({}, result.public_send(field), "#{c['name']}: #{field} must be present and empty")
      end
      # What the answer cannot say reads as the language's absence, never false or an empty string.
      (c['expect']['heldAbsent'] || []).each do |path|
        member, inner = path.split('.', 2)
        held = inner ? result.public_send(member)[inner] : result.public_send(member)
        assert_nil held, "#{c['name']}: #{path} must be absent, not false or empty"
        refute result.public_send(member).key?(inner), "#{c['name']}: #{path} is not in the answer" if inner
      end
      # A key this runner does not know would otherwise pass without being read.
      c['expect'].each_key do |key|
        assert_includes EXPECT_KEYS + EXPECT_VALUES, key, "#{c['name']}: #{key} is not asserted"
      end
      EXPECT_VALUES.each do |member|
        next unless c['expect'].key?(member)

        assert result.included?(member), "#{c['name']}: #{member} must be present"
        assert_equal c['expect'][member], result.public_send(member), "#{c['name']}: #{member}"
      end

      Typhoeus::Expectation.clear
    end
  end

  # A verified bot's detail, read member by member, its lists in the order
  # served, and every member BotDetail names; the free plan's answer has no detail.
  def test_a_bot_answer_carries_its_detail_on_a_paid_plan_alone
    paid = CORPUS['lookup'].find { |c| c['name'] == 'paid-verified-bot' }
    stub_lookups(paid['body']['ip'] => { body: paid['body'] })
    result = VPNDetection::Client.new.lookup(paid['body']['ip'])

    assert_equal true, result.is_bot
    assert result.bot?
    paid['expect']['bot'].each do |member, value|
      assert_equal value, result.bot[member], "bot.#{member}"
    end
    assert_equal VPNDetection::BotDetail.attribute_map.values.map(&:to_s).sort, result.bot.keys.sort
    assert_equal %w[Google-CloudVertexBot GoogleOther Googlebot], result.bot['agents']

    Typhoeus::Expectation.clear
    free = CORPUS['lookup'].find { |c| c['name'] == 'free-bot' }
    stub_lookups(free['body']['ip'] => { body: free['body'] })
    result = VPNDetection::Client.new.lookup(free['body']['ip'])

    assert_nil result.is_bot
    refute result.bot?
    refute result.included?(:is_bot)
    assert_nil result.bot
    refute result.included?(:bot)
  end

  def predicate_for(field)
    "#{field.delete_prefix('is_')}?"
  end

  def test_errors_are_classified_by_range_and_by_retry_after
    CORPUS['errors'].each do |c|
      stub_lookups('1.1.1.1' => { status: c['status'], body: c['body'], headers: c['headers'] })
      # No retries, so a retryable error still surfaces rather than looping.
      client = VPNDetection::Client.new(retries: 0)

      error = assert_raises(VPNDetection::Error, c['name']) { client.lookup('1.1.1.1') }
      assert_equal c['expect']['kind'], error.kind.to_s, c['name']
      assert_equal c['expect']['retryable'], error.retryable?, "#{c['name']}: retryable"
      assert_equal c['expect']['message'], error.message, "#{c['name']}: message" if c['expect']['message']
      if c['expect']['retryAfterSeconds']
        assert_equal c['expect']['retryAfterSeconds'], error.retry_after_seconds, c['name']
      end

      Typhoeus::Expectation.clear
    end
  end

  def test_batch_dedupes_short_circuits_bogons_and_keys_by_address
    c = corpus_batch('dedup-bogon-and-order-free-keying')
    calls = stub_lookups(
      '1.1.1.1' => { body: { 'ip' => '1.1.1.1', 'is_vpn' => false } },
      '8.8.8.8' => { body: { 'ip' => '8.8.8.8', 'is_vpn' => false } },
    )
    got = VPNDetection::Client.new.lookup_batch(c['input'])

    assert_equal c['expect']['keys'], got.keys
    assert_equal c['expect']['httpRequests'], calls.length
    c['expect']['bogonKeys'].each do |ip|
      assert got[ip].bogon?, "#{ip} should be a local answer"
    end
  end

  def test_one_bad_address_does_not_lose_the_rest_of_the_batch
    c = corpus_batch('partial-failure-does-not-fail-the-batch')
    stub_lookups('1.1.1.1' => { body: { 'ip' => '1.1.1.1', 'is_vpn' => false } })
    got = VPNDetection::Client.new(retries: 0).lookup_batch(c['input'])

    assert_equal c['expect']['keys'], got.keys
    c['expect']['errorKeys'].each do |ip|
      assert_kind_of VPNDetection::Error, got[ip], "#{ip} should carry its error"
      assert_equal c['expect']['errorKinds'][ip].to_sym, got[ip].kind, ip
    end
    assert_equal false, got['1.1.1.1'].is_vpn, 'the good address still answered'
  end

  def test_a_cache_hit_issues_no_second_request
    c = corpus_batch('cache-hit-issues-no-second-request')
    calls = stub_lookups('1.1.1.1' => { body: { 'ip' => '1.1.1.1', 'is_vpn' => false } })
    client = VPNDetection::Client.new

    c['repeat'].times { client.lookup_batch(c['input']) }

    assert_equal c['expect']['httpRequests'], calls.length
  end

  def test_a_large_batch_is_sent_in_chunks_of_a_thousand
    c = corpus_batch('chunks-of-one-thousand')
    calls = stub_lookups(c['input'].to_h { |ip| [ip, { body: { 'ip' => ip, 'is_vpn' => false } }] })
    got = VPNDetection::Client.new(cache: false).lookup_batch(c['input'])

    assert_equal c['expect']['keyCount'], got.size
    assert_equal c['expect']['httpRequests'], calls.length
    c['input'].each do |ip|
      assert_equal ip, got[ip].ip, "#{ip} should be answered for itself"
    end
  end

  # No cap on what one call takes: the chunking is the client's job.
  def test_an_uncapped_batch_is_chunked_rather_than_refused
    c = corpus_batch('uncapped-input-is-chunked')
    calls = stub_lookups(c['input'].to_h { |ip| [ip, { body: { 'ip' => ip, 'is_vpn' => false } }] })
    got = VPNDetection::Client.new(cache: false).lookup_batch(c['input'])

    assert_equal c['expect']['httpRequests'], calls.length
    assert_equal c['expect']['keyCount'], got.size
    c['input'].each do |ip|
      assert_equal ip, got[ip].ip, "#{ip} should be answered for itself"
    end
  end

  # A per-entry failure carries no headers, so its 429 can only be a spent
  # quota, and a 500 is the server's; neither is retried per entry, because
  # retries belong to the call and the call succeeded.
  def test_an_entry_error_is_classified_by_its_status
    c = corpus_batch('an-entry-error-is-classified-by-its-status')
    calls = stub_lookups(
      '1.1.1.1' => { body: { 'ip' => '1.1.1.1', 'is_vpn' => false } },
      '8.8.8.8' => { status: 429, body: { 'error' => 'overage cap reached; raise or remove it in Billing' } },
      '9.9.9.9' => { status: 500, body: { 'error' => 'lookup failed' } },
    )
    got = VPNDetection::Client.new(retries: 3).lookup_batch(c['input'])

    assert_equal c['expect']['keys'], got.keys
    c['expect']['errorKinds'].each do |ip, kind|
      assert_kind_of VPNDetection::Error, got[ip], "#{ip} should carry its error"
      assert_equal kind.to_sym, got[ip].kind, ip
    end
    assert_equal c['expect']['httpRequests'], calls.length
  end

  # An entry answered with cap_reached true is that entry's error, carrying its answer, as a failing
  # address's value is its error: the other entries are answered and the batch returns.
  def test_a_capped_entry_is_that_entrys_error
    c = corpus_batch('a-capped-entry-is-that-entrys-error')
    calls = stub_lookups(c['served'].to_h { |ip, body| [ip, { body: body }] })
    got = VPNDetection::Client.new(retries: 3).lookup_batch(c['input'])

    assert_equal c['expect']['keys'], got.keys
    assert_equal c['expect']['httpRequests'], calls.length, 'nothing is retried'
    c['expect']['keys'].each do |ip|
      next if c['expect']['errorKeys'].include?(ip)

      assert_kind_of VPNDetection::Result, got[ip], "#{ip} is answered"
    end
    c['expect']['errorKeys'].each do |ip|
      error = got[ip]
      assert_kind_of VPNDetection::Error, error, "#{ip} carries its error"
      assert_equal c['expect']['errorKinds'][ip].to_sym, error.kind, ip
      assert_equal c['expect']['errorRetryable'][ip], error.retryable?, "#{ip}: retryable"
      assert_equal c['expect']['errorStatus'][ip], error.status, "#{ip}: status"
      assert_equal c['expect']['errorResultIp'][ip], error.result.ip, "#{ip}: the error carries the entry's answer"
      assert_equal true, error.result.cap_reached, ip
    end
  end

  # The cache holds a capped answer at most a minute, and every hit raises again: through a lookup and
  # through a batch entry alike.
  def test_a_capped_answer_raises_again_from_the_cache
    c = corpus_batch('a-capped-answer-raises-again-from-cache')
    ip = c['input'].first
    calls = stub_lookups(c['served'].to_h { |address, body| [address, { body: body }] })
    client = VPNDetection::Client.new

    c['repeat'].times do
      error = assert_raises(VPNDetection::Error) { client.lookup(ip) }
      assert_equal c['expect']['errorKinds'][ip].to_sym, error.kind
      assert_equal ip, error.result.ip
    end
    assert_equal c['expect']['httpRequests'], calls.length, 'the repeat is a cache hit'
    assert_operator client.instance_variable_get(:@cache).expiry(ip), :<=,
                    Process.clock_gettime(Process::CLOCK_MONOTONIC) + c['expect']['maxTtlSeconds']

    entry = client.lookup_batch(c['input']).fetch(ip)
    assert_kind_of VPNDetection::Error, entry, 'a batch entry served from the cache is the error too'
    assert_equal ip, entry.result.ip
    assert_equal c['expect']['httpRequests'], calls.length
  end

  def test_two_clients_never_share_a_cached_answer
    calls = stub_lookups('1.1.1.1' => { body: { 'ip' => '1.1.1.1', 'is_vpn' => false } })
    VPNDetection::Client.new(api_key: 'key-a').lookup('1.1.1.1')
    VPNDetection::Client.new(api_key: 'key-b').lookup('1.1.1.1')

    # Two keys can be on different plans and so entitled to different fields; a
    # shared cache would serve one of them the other's shape.
    assert_equal 2, calls.length
  end

  def test_caching_can_be_turned_off
    calls = stub_lookups('1.1.1.1' => { body: { 'ip' => '1.1.1.1', 'is_vpn' => false } })
    client = VPNDetection::Client.new(cache: false)
    client.lookup('1.1.1.1')
    client.lookup('1.1.1.1')

    assert_equal 2, calls.length
  end

  # list and downloads unwrap their envelope, so the answer is wrapped back
  # under its wire name for the corpus's paths.
  VOCABULARY_CALLS = {
    'myEntitlement' => ['/api/v1/entitlement', ->(client) { client.my_entitlement }],
    'listDatabases' => ['/api/v1/database/list', ->(client) { Struct.new(:databases).new(client.database.list) }],
    'listDownloads' => ['/api/v1/database/downloads', ->(client) { Struct.new(:downloads).new(client.database.downloads) }],
    # A lookup's path is the case's own `target`.
    'lookup' => [nil, ->(client, target) { client.lookup(target) }],
  }.freeze

  def test_a_closed_vocabulary_hands_back_a_value_it_was_not_built_with
    cases = CORPUS.fetch('vocabulary').fetch('cases')
    assert_operator cases.length, :>=, 6

    cases.each do |c|
      path, call = VOCABULARY_CALLS.fetch(c['call'])
      path ||= "/#{CGI.escape(c['target'])}"
      Typhoeus.stub("#{BASE_URL}#{path}").and_return(json_response(200, c['answer']))
      client = VPNDetection::Client.new(api_key: 'k', retries: 0)
      answer = call.arity == 2 ? call.call(client, c['target']) : call.call(client)

      c['expect'].each do |member, value|
        assert_equal value, read_member(answer, member), "#{c['name']}: #{member}"
      end
      Typhoeus::Expectation.clear
    end
  end

  private

  # Walks a path of wire names through a typed answer: a list's index, a key of a
  # lookup's detail, or the generated model's reader of that name.
  def read_member(answer, path)
    path.split('.').reduce(answer) do |value, step|
      next value.fetch(Integer(step)) if step.match?(/\A\d+\z/)

      value.is_a?(Hash) ? value.fetch(step) : value.public_send(step)
    end
  end
end
