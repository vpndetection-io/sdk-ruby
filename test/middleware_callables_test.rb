# frozen_string_literal: true

# What the middleware calls is checked where it is built: a failed lookup calls
# `on_warn` or `logger`, so one that cannot be called failed the visitor's request.

require_relative 'test_helper'
require 'vpndetection/middleware'

class MiddlewareCallablesTest < Minitest::Test
  include TestHelper

  def build(**options)
    VPNDetection::Middleware::Core.new(->(_r) { '45.83.91.1' }, api_key: 'k_callables', **options)
  end

  def test_what_cannot_be_called_is_refused_when_the_middleware_is_built
    {
      { on_warn: 'warn' } => 'on_warn must respond to call',
      { logger: 'log/app.log' } => 'logger must respond to error',
      { skip: 1 } => 'skip must respond to call',
    }.each do |options, said|
      e = assert_raises(ArgumentError, options.inspect) { build(**options) }
      assert_includes e.message, said
    end
  end

  def test_false_reads_as_unset
    stub_lookups('45.83.91.1' => { status: 503, body: { 'error' => 'unavailable' } })
    core = build(on_warn: false, logger: false, skip: false, ip_selector: false, retries: 0)

    _, err = capture_io { refute core.evaluate(Object.new).nil? }

    assert_includes err, 'a lookup raised server_error'
  ensure
    Typhoeus::Expectation.clear
  end
end
