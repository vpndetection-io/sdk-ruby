# frozen_string_literal: true

# A process forked after a request has gone through libcurl, which Ethon 0.19 and
# later refuse to use again.

require_relative 'test_helper'
require 'vpndetection/middleware'

class ForkTest < Minitest::Test
  include TestHelper

  IP = '45.83.91.1'
  API_KEY = 'k_fork'
  # The `logger:` a failure is logged to as an error.
  Errors = Struct.new(:lines) do
    def error(message) = lines << "error: #{message}"
  end
  SELECTORS = VPNDetection::Middleware::Selectors.new do |request|
    VPNDetection::Middleware::RequestView.new(header: ->(_n) {}, framework_ip: -> { request })
  end

  def teardown
    Typhoeus::Expectation.clear
  end

  def setup
    skip 'this Ethon forks freely' unless defined?(Ethon::Errors::ForkSafety)
    @server = TestServer.new(delay: 0)
    @client = VPNDetection::Client.new(api_key: API_KEY, base_url: @server.base_url, cache: false)
    # The request that initializes libcurl, before the fork.
    @client.lookup(IP)
  end

  def test_every_request_in_a_fork_raises_the_sdks_own_unretried_error
    lines = in_child do
      said = []
      %i[lookup my_ip].each do |call|
        args = call == :lookup ? [IP] : []
        @client.public_send(call, *args)
      rescue VPNDetection::Error => e
        said << "#{call} #{e.kind} #{e.retryable?}"
      end
      batch = @client.lookup_batch([IP, '45.83.91.2', '10.0.0.1'])
      said << "batch #{batch.values.map { |v| v.is_a?(VPNDetection::Error) ? v.kind : v.class.name.split('::').last }.join(',')}"
      begin
        @client.database.list
      rescue VPNDetection::Error => e
        said << "list #{e.kind}"
      end
      said
    end

    assert_equal ['lookup network false', 'my_ip network false', 'batch network,network,Result', 'list network'], lines
    assert_equal 1, @server.paths.length, 'nothing was sent from the fork'
  end

  def test_a_download_in_a_fork_raises_the_sdks_own_error
    lines = in_child do
      Typhoeus.stub(%r{/api/v2/database/download}).and_return(
        Typhoeus::Response.new(code: 302, headers: { 'Location' => "#{@server.base_url}/blob" })
      )
      @client.database.download_bytes('asn_v1', 'csvgz')
      ['downloaded']
    rescue VPNDetection::Error => e
      ["#{e.kind} #{e.message.include?('forked')}"]
    end

    assert_equal ['network true'], lines
  end

  def test_the_middleware_lets_the_visitor_through_in_a_fork
    lines = in_child do
      said = []
      core = VPNDetection::Middleware::Core.new(SELECTORS.default, client: @client, block_condition: { is_vpn: true },
                                                                   on_warn: ->(m) { said << m },
                                                                   logger: Errors.new(said))
      lookup = core.evaluate(IP)
      core.evaluate(IP)
      said << "#{lookup.blocked?} #{lookup.error.kind}"
    end

    assert_equal 3, lines.length, lines.inspect
    assert_equal 'a lookup raised network, so this request was let through without being checked (logged at most ' \
                 'once a minute).', lines[0]
    assert_match(/\Aerror: nothing was sent: this process was forked.*allow_handles_after_fork!/, lines[1])
    assert_equal 'false network', lines[2]
  end

  private

  # Runs the block in a fork and answers the lines it returned, or the error
  # that escaped it. `exit!` skips the test runner's own exit hooks.
  def in_child
    reader, writer = IO.pipe
    pid = fork do
      reader.close
      begin
        writer.write(Array(yield).join("\n"))
      rescue Exception => e # rubocop:disable Lint/RescueException
        writer.write("escaped #{e.class}: #{e.message}")
      ensure
        writer.close
        exit!(0)
      end
    end
    writer.close
    out = reader.read
    Process.wait(pid)
    out.split("\n")
  ensure
    reader&.close
  end
end
