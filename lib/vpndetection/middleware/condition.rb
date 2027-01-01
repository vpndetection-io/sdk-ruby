# frozen_string_literal: true

module VPNDetection
  module Middleware
    # Deciding whether an answer is worth blocking.
    #
    # A condition is written in the shape of a served answer and keyed by the
    # same names the API uses, so what you write here reads like what you get
    # back. Symbol and string keys both work.
    #
    #   { is_vpn: true }
    #   { is_vpn: true, vpn: { provider: 'nordvpn' } }
    #   { asn: { asn: 200_000..220_000 } }
    #   { is_dcproxy: true, dcproxy: { hits: { gte: 5 } } }
    #   [{ is_vpn: true }, { is_tor: true }]   # a list is OR
    #
    # A rule on residential proxies or hosting also refuses people on iCloud
    # Private Relay, Apple's service for iPhone and Mac users, whose addresses are
    # often seen as both: check `is_relay` first in your own code rather than
    # block on either here. A `false` in a condition is ignored, so no condition
    # can leave them out.
    #
    # A value may be a scalar (equality, strings without regard to case, and a
    # Symbol as its name), a Range covering a number, an Array meaning any-of, a
    # Hash of `gte`/`gt`/`lte`/`lt` bounding a number, or a nested condition. A
    # term on a member the answer holds as a list matches when any element
    # matches it. A member set to `false` or `nil` is ignored entirely - a
    # condition states the positive signals you act on, so there is no way to
    # write "block when this is false", which would otherwise read as blocking
    # everybody.
    module Condition
      BOUND_KEYS = %w[gte gt lte lt].freeze

      module_function

      # Whether an answer satisfies the condition, and should therefore be
      # blocked.
      def matches?(condition, result)
        Array(wrap(condition)).any? { |one| matches_object?(one, result.raw) }
      end

      # The members a condition names that this answer did not carry, each by its
      # path: a top-level one (`vpn`), or one inside an object the answer does
      # carry (`vpn.confidence`, `location.city`).
      #
      # A field your plan does not include is absent rather than false, so a
      # condition naming one can never match and the block would silently never
      # fire. An object served empty is a real answer meaning the flag is false,
      # not a plan gap, so nothing inside it is missing. A populated one leaves a
      # member out only where the plan does.
      #
      # A locally answered bogon is synthesized in the widest shape, but it
      # carries no user agent verdict, which only a sent agent earns: the core
      # never asks this of a bogon's answer (report_missing returns first).
      def missing_members(condition, result)
        missing = []
        wrap(condition).each { |one| collect_missing(one, result.raw, '', missing) }
        missing
      end

      # Refuse a condition that cannot work, where the middleware is built.
      #
      # One that constrains nothing: ignoring `false` means `{ is_vpn: false }`
      # and `{}` have no terms left to satisfy, so they would match every answer
      # and block all traffic, and so would a bound with no limit set. Nobody
      # writes that on purpose, and failing when the middleware is built beats
      # discovering it in production. And one that would raise on every request
      # instead: a condition that is no Hash, or a bound whose limit is no number
      # (6.1.0 built each of them, and a NaN limit blocked every answer). And one
      # holding a value nothing in an answer can match, a Regexp say, which
      # would refuse nobody.
      def validate!(condition)
        return if condition.nil?

        conditions = wrap(condition)
        if conditions.empty?
          raise ArgumentError, 'vpndetection: an empty block condition list constrains nothing and would block nobody'
        end

        conditions.each do |one|
          check_shape!(one, condition)
          check_values!(one, '')
          next unless constraint_count(one).zero?

          raise ArgumentError,
                "vpndetection: block condition #{one.inspect} constrains nothing, which " \
                'would block every request; a member set to false or nil is ignored, so ' \
                'state the positive signals you act on'
        end
      end

      # How many leaf constraints a condition actually carries. A bound counts one
      # when it sets a limit, and none when every limit is nil.
      def constraint_count(condition)
        case condition
        when nil, false then 0
        when Hash
          bound?(condition) ? (condition.values.all?(&:nil?) ? 0 : 1) : condition.values.sum { |v| constraint_count(v) }
        when Array then condition.sum { |v| constraint_count(v) }
        else 1
        end
      end

      # A condition is a Hash, or a list of them. `nil` and `false` are Hashes' kin
      # here: they constrain nothing, which the caller says next.
      def check_shape!(one, condition)
        return if one.is_a?(Hash) || one.nil? || false.equal?(one)

        raise ArgumentError,
              "vpndetection: block_condition must be a Hash or a list of them, not #{condition.inspect}"
      end

      # Every term, at any depth, is one an answer can match. Every bound sets a
      # limit, and each limit it sets is a finite number. A bound with no limit is
      # no term, which narrows nothing: a limit read from a setting that came back
      # nil must not quietly widen what is blocked.
      def check_values!(value, path)
        case value
        when Array then value.each { |entry| check_values!(entry, path) }
        when Hash
          return check_bound!(value, path) if bound?(value)

          value.each { |member, want| check_values!(want, "#{path}#{member}.") }
        when Range then check_range!(value, path)
        when String, Symbol, Numeric, true, false, nil then nil
        else
          raise ArgumentError,
                "vpndetection: block condition #{path.chomp('.')} is a #{value.class}, which can never match " \
                "an answer: #{value.inspect}. Use a String, a Symbol, a number, a Range, true, an Array of " \
                'these, or a nested condition'
        end
      end

      # A Range is matched against a number, so it has one at an end at least,
      # and holds something.
      def check_range!(range, path)
        ends = [range.begin, range.end].compact
        numbers = ends.all? { |limit| limit.is_a?(Numeric) && limit.real? }
        return if numbers && !ends.empty? && !(ends.length == 2 && empty_range?(range))

        raise ArgumentError,
              "vpndetection: block condition #{path.chomp('.')} is a Range that holds no number: #{range.inspect}"
      end

      def empty_range?(range)
        range.exclude_end? ? range.begin >= range.end : range.begin > range.end
      end

      def check_bound!(bound, path)
        where = path.empty? ? 'a bound' : "the bound #{path.chomp('.')}"
        raise ArgumentError, "vpndetection: block condition #{where} sets no limit: #{bound.inspect}" if bound.values.all?(&:nil?)

        bound.each do |key, limit|
          next if limit.nil? || (limit.is_a?(Numeric) && limit.real? && limit.finite?)

          raise ArgumentError,
                "vpndetection: block condition #{where} has a #{key} that is not a finite number: #{limit.inspect}"
        end
      end

      def wrap(condition)
        condition.is_a?(Array) ? condition : [condition]
      end

      def collect_missing(condition, value, prefix, missing)
        condition.each do |member, want|
          next if constraint_count(want).zero?

          path = "#{prefix}#{member}"
          unless value.key?(member.to_s)
            missing << path unless missing.include?(path)
            next
          end
          nested(want).each { |one| collect_nested(one, value[member.to_s], "#{path}.", missing) }
        end
      end

      # The nested conditions a term holds: itself, or each one in a list of
      # alternatives.
      def nested(want)
        case want
        when Hash then bound?(want) ? [] : [want]
        when Array then want.flat_map { |entry| nested(entry) }
        else []
        end
      end

      # A list is never missing, and an object served empty is a real answer. A
      # number, a string or a flag holds no members, so every term inside one is
      # missing: a misspelled bound operator, `gtee` for `gte`, reads as one.
      def collect_nested(condition, got, prefix, missing)
        case got
        when Hash then collect_missing(condition, got, prefix, missing) unless got.empty?
        when String, Numeric, true, false
          condition.each do |member, want|
            path = "#{prefix}#{member}"
            missing << path unless constraint_count(want).zero? || missing.include?(path)
          end
        end
      end

      def matches_object?(condition, value)
        condition.all? do |member, want|
          next true if constraint_count(want).zero?

          matches_value?(want, value.is_a?(Hash) ? value[member.to_s] : nil)
        end
      end

      # An ABSENT member arrives here as nil, which is exactly what "not in your
      # plan" looks like. Every branch below must therefore reject it, which is
      # what makes an unserved member fail a match rather than pass it.
      #
      # A member the answer holds as a list (`pubproxy.protocols`, a `web` row)
      # matches when any element matches the term, so an object term must match
      # one element whole.
      def matches_value?(want, got)
        return got.any? { |element| matches_value?(want, element) } if got.is_a?(Array)

        case want
        when Array
          want.any? { |entry| constraint_count(entry).positive? && matches_value?(entry, got) }
        when Hash
          bound?(want) ? matches_bound?(want, got) : matches_object?(want, got)
        when String
          # Providers are lowercase slugs on the wire and a caller should not
          # have to know that, so a string compares without case.
          got.is_a?(String) && want.casecmp?(got)
        when Symbol then got.is_a?(String) && want.name.casecmp?(got)
        when Range then got.is_a?(Numeric) && want.cover?(got)
        when nil then false
        when true, false then want == got
        when Numeric then got.is_a?(Numeric) && !got.is_a?(TrueClass) && want == got
        else want == got
        end
      end

      def matches_bound?(bound, got)
        return false unless got.is_a?(Numeric)

        normalized = bound.transform_keys(&:to_s)
        return false if normalized['gte'] && got < normalized['gte']
        return false if normalized['gt'] && got <= normalized['gt']
        return false if normalized['lte'] && got > normalized['lte']

        !(normalized['lt'] && got >= normalized['lt'])
      end

      def bound?(value)
        return false unless value.is_a?(Hash)

        !value.empty? && value.keys.all? { |k| BOUND_KEYS.include?(k.to_s) }
      end
    end
  end
end
