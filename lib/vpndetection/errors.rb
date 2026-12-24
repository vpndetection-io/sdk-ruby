# frozen_string_literal: true

require 'json'
require 'time'

module VPNDetection
  # Everything this library raises.
  #
  # `:rate_limited` and `:quota_exceeded` both arrive as HTTP 429 and are NOT the
  # same thing. A rate limit is the API protecting itself and carries
  # `Retry-After`; retrying works. A spent quota carries no such header and
  # retrying will not help until the quota resets, or a paid plan's overage cap
  # is raised. The header is the only thing that distinguishes them.
  #
  # `:quota_exceeded` is also what an answer raises, with status 200, if its
  # `cap_reached` is ever true. Its {#result} is that answer, so a rescue still
  # has it.
  class Error < StandardError
    KINDS = %i[
      bad_request unauthorized forbidden rate_limited quota_exceeded server_error network
    ].freeze

    RETRYABLE = %i[rate_limited server_error network].freeze

    # What a capped answer raises with.
    CAPPED_MESSAGE = "the organization's quota is used up; this answer has the basics"

    attr_reader :kind, :status, :retry_after_seconds

    # The {Result} an answer whose `cap_reached` is true came with, on the `:quota_exceeded` it raises
    # (or a batch entry's value); nil on every other error.
    attr_reader :result

    def initialize(kind, message, status: nil, retry_after_seconds: nil, result: nil)
      super(message)
      @kind = kind
      @status = status
      @retry_after_seconds = retry_after_seconds
      @result = result
    end

    # The error a capped answer is: `:quota_exceeded`, never retried, carrying the answer.
    def self.capped(result)
      new(:quota_exceeded, CAPPED_MESSAGE, status: 200, result: result)
    end

    # Whether retrying this exact request could succeed.
    def retryable?
      RETRYABLE.include?(@kind)
    end

    # `message:` stands in for the response body, for a response whose body must
    # not be read: an object storage error page has no bounded size, so a refusal
    # from it is classified on the status alone.
    def self.from_status(status, headers, body, message: nil)
      message ||= message_of(body) || "request failed with status #{status}"
      retry_after = parse_retry_after(header(headers, 'retry-after'))
      kind = kind_for(status, headers)

      new(kind, message, status: status, retry_after_seconds: kind == :rate_limited ? retry_after : nil)
    end

    # What a response with this status is, whatever its body says.
    def self.kind_for(status, headers)
      case status
      # Present means transient, absent means a quota is spent. Nothing
      # else in the response separates the two.
      when 429 then parse_retry_after(header(headers, 'retry-after')).nil? ? :quota_exceeded : :rate_limited
      when 400 then :bad_request
      when 401 then :unauthorized
      when 403 then :forbidden
      # Every other 4xx is a CLIENT error. Classifying on the RANGE rather than
      # on an enumerated list is what keeps a 404 from a bad dataset ID falling
      # through to the retryable server_error default and being retried twice
      # before it fails.
      when 400..499 then :bad_request
      else :server_error
      end
    end

    # A Typhoeus response that never carried an HTTP status: DNS failure,
    # connection refused, TLS failure, or a timeout.
    def self.from_transport(response)
      message = response.return_message || response.return_code&.to_s || 'transport failure'
      new(:network, message)
    end

    # A per-entry failure inside a successful batch: the status the single lookup
    # would have answered, and its message, with no headers at all - so a 429
    # here is a spent quota, which is the only kind the API puts in an entry.
    def self.from_entry(status, message)
      from_status(status.to_i, {}, nil, message: message.to_s)
    end

    # Case-insensitive, and works with a plain Hash as well as with the
    # case-blind header object Typhoeus builds from a live response.
    def self.header(headers, name)
      return nil if headers.nil?

      value = headers[name] || headers[name.split('-').map(&:capitalize).join('-')]
      value = headers.find { |k, _| k.to_s.downcase == name }&.last if value.nil?
      value.is_a?(Array) ? value.last : value
    end

    # The two APIs behind this host answer with different envelopes: the lookup
    # endpoint uses `error`, the database endpoints use `rc`. Both are read here
    # so a caller never has to know which one they hit. An intermediary's HTML
    # error page parses as neither and leaves the status to speak for itself.
    def self.message_of(body)
      parsed = body.is_a?(String) ? (JSON.parse(body) rescue nil) : body
      return nil unless parsed.is_a?(Hash)

      %w[error rc].each do |key|
        value = parsed[key]
        return value if value.is_a?(String) && !value.empty?
      end
      nil
    end

    # Seconds as digits, or an HTTP date, and nothing else: `Float()` would also
    # read `0x10`, `1_0` and `1e3` as a wait.
    def self.parse_retry_after(value)
      value = value.to_s.strip
      return nil if value.empty?
      return Integer(value, 10) if value.match?(/\A\d+\z/)

      # The header also permits an HTTP date, naming a real day: `Time.httpdate`
      # reads `31 Nov` as 1 December, and the day it names comes first in all
      # three forms.
      when_at = Time.httpdate(value) rescue nil
      return nil if when_at.nil? || when_at.day != value[/\d+/].to_i

      [0, (when_at - Time.now).ceil].max
    end

    private_class_method :header, :message_of, :parse_retry_after
  end

  # Ethon 0.19 and later refuse a libcurl that was first used before the
  # process was forked, so a forked worker that inherits it can send nothing.
  # Never retried: asking again from the same process gets the same refusal.
  class ForkedProcessError < Error
    MESSAGE = 'nothing was sent: this process was forked after a request had gone through libcurl, which ' \
              'Ethon refuses to use again. Send no request before your server forks its workers, or, on ' \
              'Linux, call Ethon::Curl.allow_handles_after_fork! in each worker before its first request'

    # Runs the block, raising this error in place of Ethon's refusal. An older
    # Ethon has no such refusal, so it is looked for only where it exists.
    def self.guard
      yield
    rescue StandardError => e
      raise unless defined?(::Ethon::Errors::ForkSafety) && e.is_a?(::Ethon::Errors::ForkSafety)

      raise new(:network, MESSAGE)
    end

    def retryable?
      false
    end
  end
  private_constant :ForkedProcessError

  # The authorization server refusing an OAuth request: a 4xx whose body names an
  # RFC 6749 `error` code. Never retryable, whatever the status, because every
  # code it can carry answers the request as it was made.
  #
  # Not `OauthError`: that constant is the generated model of the error body.
  class OauthRequestError < Error
    # The `error` code, such as `slow_down` or `invalid_grant`.
    attr_reader :error_code
    # `error_description` when the server sent one as a string, otherwise nil.
    attr_reader :error_description

    # The refusal a response carries, as the most specific class its code has.
    def self.for_code(error_code, error_description, status:, headers: {})
      klass = case error_code
              when 'access_denied' then OauthAccessDeniedError
              when 'expired_token' then OauthExpiredTokenError
              else OauthRequestError
              end
      klass.new(error_code, error_description, kind: Error.kind_for(status, headers), status: status)
    end

    def initialize(error_code, error_description = nil, kind: :bad_request, status: nil)
      super(kind, error_description.nil? ? error_code : "#{error_code}: #{error_description}", status: status)
      @error_code = error_code
      @error_description = error_description
    end

    def retryable?
      false
    end
  end

  # The person refused the sign-in. Their device code is spent.
  class OauthAccessDeniedError < OauthRequestError; end

  # The device code is no longer valid: it expired, or was already exchanged or
  # refused. Raised with no status when {OauthApi#poll_device_token} reaches the
  # code's lifetime before the server says so.
  class OauthExpiredTokenError < OauthRequestError; end
end
