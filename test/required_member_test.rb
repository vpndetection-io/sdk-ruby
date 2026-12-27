# frozen_string_literal: true

# A member the spec requires and lets be null has to be in the answer: null says
# a key never expires or has no cap, and a member left out read as the same.

require_relative 'test_helper'

class RequiredMemberTest < Minitest::Test
  include TestHelper

  ENTITLEMENT = {
    'org_id' => 'o', 'apikey' => { 'id' => 'k', 'expires' => nil, 'allowed_cidrs' => [] },
    'plan' => { 'key' => 'max', 'name' => 'Max', 'tier' => 'max' },
    'usage' => {
      'requests' => 1, 'quota' => 2, 'hard_limit' => nil,
      'window_start' => '2026-09-04T07:00:00Z', 'window_end' => '2026-10-04T07:00:00Z',
    },
  }.freeze
  DATABASES = {
    'databases' => [{
      'base' => 'vpn_ip', 'name' => 'VPN IP', 'summary' => 'rows', 'license_type' => nil, 'starts' => nil,
      'expires' => nil, 'renews_at' => nil, 'notice_due_at' => nil, 'in_term' => false,
      'standing' => 'unlicensed', 'open' => false,
      'versions' => [{ 'id' => 'vpn_ip_v1', 'version' => 1, 'formats' => [{ 'format' => 'csvgz', 'bytes' => nil }] }],
    }],
  }.freeze
  DOWNLOADS = {
    'downloads' => [{
      'dataset_id' => 'vpn_ip_v1', 'format' => 'csvgz', 'outcome' => 'ok', 'sample' => false, 'open' => false,
      'bytes' => nil, 'http_status' => nil, 'apikey_id' => nil, 'client_ip' => nil, 'user_agent' => nil,
      'created' => '2026-09-02T10:00:00Z',
    }],
  }.freeze

  # Each call, its answer and the path of every member of it that is required and nullable.
  CALLS = {
    'my_entitlement' => [
      ->(client) { client.my_entitlement }, ENTITLEMENT,
      [%w[apikey expires], %w[usage hard_limit]],
    ],
    'database.list' => [
      ->(client) { client.database.list }, DATABASES,
      [
        ['databases', 0, 'license_type'], ['databases', 0, 'starts'], ['databases', 0, 'expires'],
        ['databases', 0, 'renews_at'], ['databases', 0, 'notice_due_at'],
        ['databases', 0, 'versions', 0, 'formats', 0, 'bytes'],
      ],
    ],
    'database.downloads' => [
      ->(client) { client.database.downloads }, DOWNLOADS,
      %w[bytes http_status apikey_id client_ip user_agent].map { |member| ['downloads', 0, member] },
    ],
  }.freeze

  def setup
    Typhoeus::Expectation.clear
    @client = VPNDetection::Client.new(api_key: 'k_required', retries: 1)
  end

  def teardown
    Typhoeus::Expectation.clear
  end

  def serve(body)
    Typhoeus::Expectation.clear
    sent = []
    Typhoeus.stub(%r{\A#{Regexp.escape(BASE_URL)}/}).and_return do |request|
      sent << request.url
      json_response(200, body)
    end
    sent
  end

  def test_a_null_member_is_read_as_the_answer
    CALLS.each do |name, (call, body, _paths)|
      serve(body)

      refute_nil call.call(@client), name
    end
  end

  def test_a_member_left_out_is_a_retried_server_error
    CALLS.each do |name, (call, body, paths)|
      paths.each do |path|
        broken = Marshal.load(Marshal.dump(body))
        broken.dig(*path[0...-1]).delete(path.last)
        sent = serve(broken)
        why = "#{name} without #{path.join('.')}"

        error = assert_raises(VPNDetection::Error, why) { call.call(@client) }

        assert_equal :server_error, error.kind, "#{why}: #{error.message}"
        assert_equal 200, error.status, why
        assert_includes error.message, "#{path.last} is missing", why
        assert_equal 2, sent.length, "#{why}: retried"
      end
    end
  end

  # The list above is every one the spec has among what these calls read.
  def test_every_required_nullable_member_is_listed
    listed = CALLS.values.flat_map { |(_, _, paths)| paths.map(&:last) }.sort
    read = VPNDetection::Transport::REQUIRED.flat_map do |name, members|
      model = VPNDetection.const_get(name)
      (members & model.openapi_nullable.to_a).map(&:to_s)
    end

    assert_equal read.sort, listed
  end
end
