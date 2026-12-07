# frozen_string_literal: true

require 'lru_redux'

module VPNDetection
  # The per-client answer cache.
  #
  # Per instance and never global: two clients with different keys are on
  # different plans and entitled to different fields, so a shared cache would
  # serve one of them the other's shape. Errors are never stored and bogons
  # never reach it.
  #
  # A capped answer, if one ever arrives, can change as soon as the
  # organization's quota resets, or its plan or overage cap changes, so it
  # stays a minute at most rather than the TTL. It is still cached, or a busy
  # process would send every repeat to the API; each hit raises again.
  class Cache
    # The longest a capped answer is held, in seconds.
    REDUCED_TTL = 60

    # The shortest TTL held, in seconds: below a millisecond an entry is stale
    # before a second lookup can reach it, so the cache would keep nothing.
    SHORTEST_TTL = 0.001

    # Refused here, when the client is built, with the option's own name: TTL 0 and
    # 1 ns built a cache that kept nothing, nil built and then raised a raw
    # TypeError on every lookup, and a size of 1.5 or "5" was cut with `to_i`
    # (6.1.0).
    def initialize(max_size:, ttl:)
      unless max_size.is_a?(Integer) && max_size >= 1
        raise ArgumentError, "cache_max_size must be an Integer from 1, not #{max_size.inspect}"
      end
      unless ttl.is_a?(Numeric) && ttl.real? && ttl.finite? && ttl >= SHORTEST_TTL
        raise ArgumentError,
              "cache_ttl must be a finite number of seconds from #{SHORTEST_TTL}, not #{ttl.inspect}"
      end

      @ttl = ttl
      @store = LruRedux::TTL::ThreadSafeCache.new(max_size, ttl)
    end

    def get(key)
      value, expires = @store[key]
      return nil if expires.nil?
      return value if now < expires

      @store.delete(key)
      nil
    end

    def set(key, value)
      @store[key] = [value, now + life_of(value)]
    end

    # When the answer held for `key` goes stale, on the monotonic clock, or nil.
    def expiry(key)
      @store[key]&.last
    end

    def clear
      @store.clear
    end

    def size
      @store.count
    end

    private

    def life_of(value)
      capped = value.respond_to?(:cap_reached?) && value.cap_reached?
      capped ? [@ttl, REDUCED_TTL].min : @ttl
    end

    def now
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end
  end
end
