# frozen_string_literal: true

# Printing anything that holds a client leaves the API key out.

require 'pp'

require_relative 'test_helper'
require 'vpndetection/middleware'

class InspectTest < Minitest::Test
  KEY = 'k_secret_in_inspect'

  def test_printing_a_key_response_hides_its_key_but_storing_it_keeps_it
    created = VPNDetection::AccountCreatedApikey.new(rc: 'OK', id: 'key1', key: KEY)
    revealed = VPNDetection::AccountRevealedApikey.new(rc: 'OK', key: KEY)
    [created, revealed].each do |answer|
      [answer.inspect, answer.to_s, answer.pretty_inspect, [answer].inspect].each do |printed|
        refute_includes printed, KEY
      end
      assert_equal KEY, answer.to_hash[:key]
      assert_equal answer.to_hash.to_s, JSON.parse(answer.to_json)
      assert_equal answer.to_hash.to_s, JSON.parse(JSON.generate(answer))
    end
  end

  def test_printing_a_client_or_middleware_leaves_visitors_out
    peer = '45.83.91.1'
    server = TestServer.new(delay: 0)
    client = VPNDetection::Client.new(api_key: KEY, base_url: server.base_url)
    core = VPNDetection::Middleware::Core.new(->(_r) { peer }, ->(_r) { 'Googlebot/2.1' },
                                             client: client, allow_bots: true)
    assert core.evaluate(Object.new).result
    refute_empty server.paths

    [client, core].each do |held|
      [held.inspect, held.pretty_inspect].each do |printed|
        refute_includes printed, peer
        refute_includes printed, 'Googlebot'
      end
    end
  ensure
    server&.stop
  end

  def test_no_object_holding_the_key_prints_it
    client = VPNDetection::Client.new(api_key: KEY)
    core = VPNDetection::Middleware::Core.new(->(_r) {}, api_key: KEY)
    transport = client.instance_variable_get(:@transport)

    [client, client.database, client.oauth, core, transport, transport.config].each do |held|
      refute_includes held.inspect, KEY, held.class.name
      refute_includes held.pretty_inspect, KEY, held.class.name
    end
    assert_includes transport.inspect, 'base_url="https://api.vpndetection.io"'
  end

  def test_a_token_response_prints_no_token_or_key
    secrets = { access_token: 's3cret_access', refresh_token: 's3cret_refresh', apikey: 's3cret_key' }
    tokens = VPNDetection::TokenResponse.new(secrets.merge(token_type: 'Bearer', expires_in: 3600, apikey_id: 'mk_1'))

    [tokens.inspect, tokens.to_s, tokens.pretty_inspect, [tokens].inspect].each do |printed|
      refute_includes printed, 's3cret'
      assert_includes printed, 'expires_in=3600'
      assert_includes printed, 'apikey_id="mk_1"'
    end
    assert_equal 's3cret_access', tokens.to_hash[:access_token], 'storing it still carries every member'
    assert_stored_whole tokens
    assert_equal %w[s3cret_access s3cret_refresh s3cret_key],
                 JSON.parse(tokens.to_json).values_at('access_token', 'refresh_token', 'mslm:apikey')
  end

  def test_a_device_authorization_prints_no_device_code
    device = VPNDetection::DeviceAuthorization.new(device_code: 's3cret_device', user_code: 'WXYZ-1234',
                                                   verification_uri: 'https://example.test/device',
                                                   expires_in: 600, interval: 5)

    [device.inspect, device.to_s, device.pretty_inspect].each do |printed|
      refute_includes printed, 's3cret'
      assert_includes printed, 'user_code="WXYZ-1234"'
    end
    assert_equal 's3cret_device', device.to_hash[:device_code]
    assert_stored_whole device
    assert_equal 's3cret_device', JSON.parse(device.to_json)['device_code']
  end

  private

  # What an app stores with `to_json` or `JSON.generate` reads back as every member.
  def assert_stored_whole(answer)
    expected = answer.to_hash.transform_keys(&:to_s)
    [answer.to_json, JSON.generate(answer), JSON.pretty_generate(answer)].each do |stored|
      assert_equal expected, JSON.parse(stored)
    end
    assert_equal [expected], JSON.parse([answer].to_json)
  end
end
