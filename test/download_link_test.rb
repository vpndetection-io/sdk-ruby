# frozen_string_literal: true

# What a database call does with a redirect that is no link it can hand back or follow, and with an ID in a
# wide encoding.

require 'tmpdir'

require_relative 'test_helper'

class DownloadLinkTest < Minitest::Test
  include TestHelper

  def teardown
    Typhoeus::Expectation.clear
    @server&.stop
  end

  def stub_link(location)
    Typhoeus::Expectation.clear
    calls = []
    Typhoeus.stub("#{BASE_URL}/api/v1/database/download").and_return do |request|
      calls << request
      json_response(302, {}, { 'Location' => location })
    end
    calls
  end

  def client(**options)
    VPNDetection::Client.new(api_key: 'k', retries: 0, **options)
  end

  def test_a_location_that_is_no_whole_http_url_is_a_retried_server_error_that_leaves_it_out
    ['/dl/x?sig=s3cret', '//storage.example/x?sig=s3cret', 'x?sig=s3cret', 'https:x?sig=s3cret',
     'http:///x?sig=s3cret', 'https://:443/x?sig=s3cret', 'ftp://storage.example/x?sig=s3cret',
     'https://user@/x?sig=s3cret', 'https://u:p@:443/x?sig=s3cret', 'https:// /x?sig=s3cret'].each do |location|
      calls = stub_link(location)
      error = assert_raises(VPNDetection::Error, location) do
        client(retries: 1).database.download_url('cdn_ip_v1', 'csvgz')
      end

      assert_equal [:server_error, 302], [error.kind, error.status], location
      assert_equal 2, calls.length, location
      refute_includes error.full_message(highlight: false), 's3cret', location
    end
  end

  def test_a_dataset_id_or_a_build_in_a_wide_encoding_is_sent_as_its_utf8_text
    calls = stub_link('https://storage.example/x')

    client.database.download_url('cdn_ip_v1'.encode('UTF-16LE'), 'csvgz'.encode('UTF-16LE'),
                                 build: '20261105.0t53s5'.encode('UTF-16LE'))

    assert_equal "#{BASE_URL}/api/v1/database/download?id=cdn_ip_v1&format=csvgz&build=20261105.0t53s5",
                 calls.first.url
  end

  def test_a_dataset_id_that_is_no_text_is_a_bad_request_with_nothing_sent
    calls = stub_link('https://storage.example/x')
    broken = "cdn_\xff".dup.force_encoding(Encoding::UTF_8)

    error = assert_raises(VPNDetection::Error) { client.database.download_url(broken, 'csvgz') }

    assert_equal :bad_request, error.kind
    assert_empty calls
  end

  # curl keeps the 3xx as the status of a redirect it could not follow, which is the transfer failing rather
  # than object storage refusing the link.
  def test_a_redirect_from_storage_that_cannot_be_followed_is_a_retried_network_error
    closed = TCPServer.new('127.0.0.1', 0)
    dead = "http://127.0.0.1:#{closed.addr[1]}/db?X-Signature=s3cretsig"
    closed.close
    # With no Location to follow, the 302 is storage's own answer.
    [[dead, :network, nil], [nil, :server_error, 302]].each do |target, kind, status|
      @server&.stop
      @server = TestServer.new(delay: 0) do |path|
        next [302, '', { 'Location' => "#{@server.base_url}/blob" }] if path.start_with?('/api/')

        [302, 'move', target ? { 'Location' => target } : {}]
      end

      error = assert_raises(VPNDetection::Error) do
        client(base_url: @server.base_url, retries: 1).database.download_bytes('cdn_ip_v1', 'mmdb')
      end

      assert_equal kind, error.kind, error.message
      status.nil? ? assert_nil(error.status) : assert_equal(status, error.status)
      assert_equal 2, @server.paths.count('/blob'), target.inspect
      refute_includes error.full_message(highlight: false), 's3cretsig'
    end
  end
end
