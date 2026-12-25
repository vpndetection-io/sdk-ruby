# frozen_string_literal: true

require_relative 'test_helper'
require 'cgi'
require 'vpndetection/middleware'

# One IPv6 address has many spellings, and a client sees one address.
#
# A proxy header can carry `2606:4700:4700:0:0:0:0:1111` or `2A00:1450::1` where
# the socket peer is always `2606:4700:4700::1111` or `2a00:1450::1`, and the
# API answers the canonical text whichever it is sent. Through 6.1.2 each
# spelling was its own cache entry, its own request and its own bound of four
# crawler agents, so four spellings let sixteen agents through.
class Ipv6SpellingsTest < Minitest::Test
  include TestHelper

  GROUPS = TestHelper::CORPUS.fetch('ipv6Spellings')

  Req = Struct.new(:ip, :agent)

  CORE_SELECTORS = [->(request) { request.ip }, ->(request) { request.agent }].freeze

  # Answers every address as the API does, in its canonical text, as a verified
  # crawler's, and records what each request carried.
  def setup
    @lookups = []
    @batches = []
    @carries = nil
    @server = TestServer.new(delay: 0) do |target, body|
      path, query = target.split('?', 2)
      if path == '/batch'
        sent = JSON.parse(body)
        @batches << sent
        agents = sent['user_agents'] || {}
        results = sent['ips'].to_h { |ip| [ip, answer(agents[ip])] }
        [200, JSON.generate('results' => results, 'errors' => {})]
      else
        agent = URI.decode_www_form(query.to_s).to_h['user_agent']
        @lookups << [CGI.unescape(path[1..]), agent]
        [200, JSON.generate(answer(agent))]
      end
    end
  end

  def teardown
    @server.stop
  end

  def answer(agent)
    body = { 'ip' => @carries, 'is_vpn' => false, 'bot' => { 'verified' => true } }
    body['user_agent'] = { 'agent' => agent[0, 16], 'kind' => 'bot', 'verdict' => 'verified' } if agent
    body
  end

  def client
    VPNDetection::Client.new(base_url: @server.base_url, retries: 0)
  end

  def each_group
    GROUPS.each do |group|
      @lookups.clear
      @batches.clear
      @carries = group['carries']
      yield group, client
    end
  end

  def test_every_spelling_of_an_address_is_one_cached_request
    each_group do |group, c|
      answers = group['ips'].map { |spelling| c.lookup(spelling) }

      assert_equal [group['carries']], @lookups.map(&:first), group['why']
      assert_equal [group['carries']], answers.map(&:ip).uniq
    end
  end

  def test_a_batch_sends_an_address_once_and_answers_each_spelling_as_passed
    each_group do |group, c|
      answers = c.lookup_batch(group['ips'])

      assert_equal [{ 'ips' => [group['carries']] }], @batches, group['why']
      assert_equal group['ips'], answers.keys, 'each key is the address as it was passed'
      assert_equal [group['carries']], answers.values.map(&:ip).uniq
      assert_equal 1, answers.values.map(&:object_id).uniq.length, 'one answer, many keys'
    end
  end

  def test_a_lookup_and_a_batch_share_one_cache_entry_across_spellings
    each_group do |group, c|
      first, *rest = group['ips']
      c.lookup(first)
      batched = c.lookup_batch(rest)
      c.lookup(rest.last)

      assert_equal [group['carries']], @lookups.map(&:first), 'the lookup answered the batch'
      assert_empty @batches
      assert_equal rest, batched.keys

      @lookups.clear
      other = client
      other.lookup_batch(rest)
      other.lookup(first)

      assert_empty @lookups, 'the batch answered the lookup'
    end
  end

  def test_a_batch_keys_the_user_agents_by_the_text_it_sends
    each_group do |group, c|
      agent = 'Examplebot/1.0'
      c.lookup_batch(group['ips'], user_agents: { group['ips'].last => agent })

      assert_equal [{ 'ips' => [group['carries']], 'user_agents' => { group['carries'] => agent } }], @batches
    end
  end

  # The text sent is RFC 5952's: a single zero group stays, the first of the
  # longest runs is compressed, and no tail is dotted.
  def test_the_text_sent_is_the_canonical_one
    {
      '2606:4700:0:1:1:1:1:1' => '2606:4700:0:1:1:1:1:1',
      '2606:4700:0:0:1:0:0:1' => '2606:4700::1:0:0:1',
      '2A00:0:0:1:0:0:0:1' => '2a00:0:0:1::1',
      '2a00:1450:0:0:0:0:0:0' => '2a00:1450::',
      '2a00:0:0:0:0:0:0:1' => '2a00::1',
      '2002:0808:0808:0:0:0:0:1' => '2002:808:808::1',
    }.each do |given, canonical|
      @lookups.clear
      @carries = canonical
      client.lookup(given)

      assert_equal [canonical], @lookups.map(&:first), given
    end
  end

  def test_an_ipv4_address_a_bogon_and_what_is_no_address_are_sent_as_given
    @carries = '9.9.9.9'
    c = client
    bogon = c.lookup('FE80:0:0:0:0:0:0:1')
    mapped = c.lookup('::FFFF:10.0.0.1')
    c.lookup('8.8.8.8')
    assert_raises(VPNDetection::Error) { c.lookup('[2606:4700:4700:0:0:0:0:1111]') }
    c.lookup('2606:4700:4700::1111%eth0')
    batched = c.lookup_batch(['FE80:0:0:0:0:0:0:1', 'fe80::1', '9.9.9.9'])

    assert bogon.bogon?
    assert_equal 'FE80:0:0:0:0:0:0:1', bogon.ip, 'a bogon keeps the text it was given'
    assert_equal '10.0.0.1', mapped.ip
    assert_equal ['FE80:0:0:0:0:0:0:1', 'fe80::1', '9.9.9.9'], batched.keys
    assert_equal ['FE80:0:0:0:0:0:0:1', 'fe80::1', '9.9.9.9'], batched.values.map(&:ip)
    assert_equal ['8.8.8.8', '2606:4700:4700::1111%eth0'], @lookups.map(&:first)
    assert_equal [{ 'ips' => ['9.9.9.9'] }], @batches
  end

  def core
    VPNDetection::Middleware::Core.new(*CORE_SELECTORS, client: client, allow_bots: true,
                                                        block_condition: { ip: [@carries] })
  end

  # Five crawler agents from each spelling, no agent twice: the first four
  # reach the origin and every later request goes bare, passing because the
  # answer vouches for its address.
  def test_the_spellings_of_an_address_share_one_bound_of_four_agents
    each_group do |group, _client|
      c = core
      lookups = group['ips'].each_with_index.flat_map do |spelling, i|
        Array.new(5) { |n| c.evaluate(Req.new(spelling, "Mozilla/5.0 (compatible; Examplebot/#{i}.#{n})")) }
      end

      assert_equal Array.new(4) { |n| "Mozilla/5.0 (compatible; Examplebot/0.#{n})" },
                   @lookups.filter_map(&:last), group['why']
      lookups.each_with_index do |lookup, position|
        refute lookup.blocked?, "request #{position} passed as a crawler"
      end
      assert c.evaluate(Req.new(group['ips'].first, 'Mozilla/5.0 (X11; Linux x86_64) Chrome/151.0')).blocked?,
             'a browser on that address is judged by the condition'
    end
  end
end
