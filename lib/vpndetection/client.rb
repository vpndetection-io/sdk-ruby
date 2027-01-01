# frozen_string_literal: true

require 'typhoeus'

module VPNDetection
  DEFAULT_BASE_URL = 'https://api.vpndetection.io'
  DEFAULT_CACHE_MAX_SIZE = 10_000
  DEFAULT_CACHE_TTL = 3600
  DEFAULT_CONCURRENCY = 8
  DEFAULT_RETRIES = 2
  DEFAULT_TIMEOUT = 30
  # The most addresses POST /batch takes in one call; a larger batch is sent in
  # chunks of at most this size, and of at most 3 MB of body.
  BATCH_MAX = 1000

  # A client for the VPNDetection API.
  #
  # The cache is per instance, so an answer is never shared between two clients
  # holding different API keys and therefore entitled to different fields.
  class Client
    # The licensed dataset downloads, for keys that carry the `db.download` scope.
    attr_reader :database
    # Signing a person in with OAuth, which is how a program gets a key to build
    # a client with.
    attr_reader :oauth

    # @param api_key [String, nil] your API key, `ENV['VPNDETECTION_API_KEY']` in
    #   the examples. A free key answers the core answer on its organization's
    #   quota: `ip`, `is_bogon`, `is_vpn`, the Tor and relay members, `is_anycast`,
    #   `hostname`, and `location` and `asn` to the country. Past the quota each
    #   lookup raises `:quota_exceeded` until the quota resets. A paid plan
    #   answers more fields. A batch needs a key on a paid plan. It is trimmed,
    #   and a key of blanks alone is no key.
    # @param base_url [String] the API, an http or https URL.
    #   Percent-encode a `/`, `?` or `#` in a login's password, and an `@` in the path.
    # @param cache [Boolean] pass false to disable caching.
    # @param cache_max_size [Integer] answers held at most, from 1.
    # @param cache_ttl [Numeric] how long an answer stays fresh, in seconds, from
    #   0.001 and finite; an answer marked cap_reached stays a minute at most,
    #   and raises on every hit.
    # @param concurrency [Integer] batch requests - chunks of up to 1000 addresses
    #   and 3 MB - in flight during a batch, from 1.
    # @param retries [Integer] extra attempts for a transient failure, from 0. Each
    #   waits the server's `Retry-After` when it sent one of at most about 24.8
    #   days, and otherwise a backoff of 250 ms that doubles per retry.
    # @param timeout [Numeric, nil] seconds one request may take before it is
    #   abandoned, 0 for no bound; nil is the default, 30 seconds. Applies per ATTEMPT, so a retried call may take
    #   longer in total, and every call that takes `retries:` also takes
    #   `timeout:` to override it. A dataset transfer bounds only its connect
    #   phase with it.
    # @raise [ArgumentError] for an `api_key` with a control character in it, for a
    #   `base_url` that is no http(s) URL or has an `@` after its host, and
    #   for a `cache_max_size` that is not an Integer from 1 or a `cache_ttl` that
    #   is not a finite number from 0.001, where the cache is on.
    # @raise [ArgumentError] for a `timeout`, here or on any call, that is
    #   negative, not a finite number, or past 2147483 seconds, the longest curl
    #   holds, for a `retries`, here or on any call, that is not an Integer from
    #   0, and for a `concurrency` that is not an Integer from 1.
    # @param transport [Transport, nil] override the HTTP layer, mostly for tests.
    def initialize(api_key: nil, base_url: DEFAULT_BASE_URL, cache: true,
                   cache_max_size: DEFAULT_CACHE_MAX_SIZE, cache_ttl: DEFAULT_CACHE_TTL,
                   concurrency: DEFAULT_CONCURRENCY, retries: DEFAULT_RETRIES,
                   timeout: DEFAULT_TIMEOUT, transport: nil)
      retries = Retries.checked_count(retries)
      # Refused where it is set: through 5.11.3 each batch refused it instead.
      unless concurrency?(concurrency)
        raise ArgumentError, "concurrency must be an Integer from 1, not #{concurrency.inspect}"
      end
      @transport = transport || Transport.new(
        Transport::Config.new(api_key: api_key, base_url: base_url, timeout: timeout),
      )
      @cache = cache ? Cache.new(max_size: cache_max_size, ttl: cache_ttl) : nil
      # The addresses with a request in flight, each a Flight its waiters block on.
      @flights = {}
      @flights_lock = Mutex.new
      @concurrency = concurrency
      @retries = retries
      @database = DatabaseApi.new(@transport, retries: retries)
      @oauth = OauthApi.new(@transport, retries: retries)
    end

    # The cache and requests in flight can identify a visitor.
    def inspect
      "#<#{self.class.name} base_url=#{as_json['base_url'].inspect}>"
    end

    # Active Support walks instance variables independently of inspect.
    # @api private
    def as_json(_options = nil)
      @transport.is_a?(Transport) ? @transport.as_json : {}
    end

    # Whether an address is private, loopback, link-local, documentation,
    # multicast or otherwise not routable, including the IPv6 equivalents and
    # the 6to4 and Teredo ranges.
    #
    # These are the addresses {#lookup} answers locally. Exposed here so the
    # check is reachable from the client you already hold; the same predicate is
    # also on the module itself, for code with no client to hand.
    def bogon?(ip)
      Bogon.bogon?(ip)
    end

    # Classify one address.
    #
    # A bogon is answered locally and never reaches the network, and text that
    # is no IP address is refused there too. Everything else is served, then
    # cached for this instance.
    #
    # A spent quota raises `:quota_exceeded`, a 429 without `Retry-After` that
    # is never retried, until the quota resets.
    #
    # If an answer ever has `cap_reached` true, it is never returned
    # either: it raises `:quota_exceeded`, not retryable, with status 200, and
    # the error's {Error#result} is the answer. A cached one raises again on
    # every call until it goes stale, which is at most a minute. No option turns
    # it off; rescue the error to carry on. A bogon never raises it.
    #
    # @param retries [Integer, nil] extra attempts, for THIS call only.
    # @param timeout [Numeric, nil] seconds each attempt may take, for THIS call only.
    # @param user_agent [String, nil] the `User-Agent` of the request you are
    #   deciding on. On a plan that answers it, the answer then carries
    #   {Result#user_agent}: the agent it names, and whether this address bears
    #   that out. An empty one is none. An answer with one is cached apart
    #   from the address's plain answer and from another agent's. A bogon is still
    #   answered locally, with no `user_agent`.
    # @raise [ArgumentError] for a `user_agent` that is not a String.
    # @raise [Error] `:bad_request`, with no status and nothing sent, for text
    #   that is no IP address.
    # @raise [Error] `:quota_exceeded` for a spent quota or a capped answer, as above.
    def lookup(ip, retries: nil, timeout: nil, user_agent: nil)
      # Here as well as in the transport: a bogon or a cached answer returns before any request.
      Transport.checked_timeout(timeout) unless timeout.nil?
      Retries.checked_count(retries) unless retries.nil?
      agent = Transport.checked_user_agent(user_agent)
      # A UTF-16 string raised Encoding::CompatibilityError out of the tests below.
      raise not_an_address unless ip.to_s.encoding.ascii_compatible?

      # Judged, cached and sent as the address it carries: the IPv4 one if it is
      # mapped, an IPv6 one in its canonical text.
      ip = Bogon.carried(ip)
      return Bogon.result(ip) if Bogon.bogon?(ip)
      # The address is a path of its own on the API, so other text is another
      # call: `myip` answers for the caller's own address.
      raise not_an_address unless Bogon.address?(Bogon.unzoned(ip.to_s))

      key = key_of(ip, agent)
      loop do
        hit = @cache&.get(key)
        return answered(hit) unless hit.nil?

        flight, leader = board(key)
        return answered(fetch(ip, agent, retries, timeout)) if flight.nil?

        if leader
          # Read once more now the address is boarded: a leader that landed
          # between the miss above and boarding has already cached its answer.
          hit = @cache.get(key)
          return answered(unboard(key, flight, :served, hit)) unless hit.nil?

          return answered(lead(key, flight) { fetch(ip, agent, retries, timeout) })
        end
        state, value = flight.wait
        return answered(value) if state == :served
        raise value if state == :failed
        # :abandoned - its leader never finished, so this caller asks again.
      end
    end

    # Classify the address this client is calling from.
    #
    # The same answer {#lookup} would give for that address, at the same cost
    # against your organization's quota. The address is the one our edge observed, so a
    # call made through a proxy or a VPN reports the exit it left through -
    # usually the point of asking.
    #
    # Deliberately NOT cached. The cache is keyed by address, and which address
    # this is IS the question: a machine that moves between networks would
    # otherwise be told where it used to be.
    #
    # @param user_agent [String, nil] as {#lookup} takes it.
    # @raise [Error] `:quota_exceeded` for a spent quota or a capped answer, as {#lookup} does.
    def my_ip(retries: nil, timeout: nil, user_agent: nil)
      Retries.checked_count(retries) unless retries.nil?
      agent = Transport.checked_user_agent(user_agent)
      result = Retries.with_retries(retries || @retries) do
        Transport.lookup_result(@transport.myip_request(timeout: timeout, user_agent: agent).run)
      end
      answered(result)
    end

    # What this client's key is entitled to, and how much of it has been used.
    #
    # Named for what it answers rather than `me`, which sits one letter from
    # {#my_ip} and means something quite different: one is which address you are
    # calling FROM, the other is what the key you are calling WITH may spend.
    #
    # A client built without an API key gets an unauthorized error here, as
    # there is no plan to report.
    #
    # Usage counts against your organization's quota, from `window_start` to
    # `window_end`, and it is the same number a lookup is gated on.
    # `hard_limit` is where answers stop (on the free plan, the quota); nil
    # means never, the normal state of a paid plan with no overage cap, which is
    # not the same as zero. It can lag by a few seconds, because
    # requests are counted in memory and flushed in aggregate.
    #
    # Deliberately NOT cached: the whole point is what has been spent, and a
    # cached answer is a wrong one within seconds of the next request.
    #
    # @return [Entitlement]
    def my_entitlement(retries: nil, timeout: nil)
      Retries.checked_count(retries) unless retries.nil?
      Retries.with_retries(retries || @retries) do
        Transport.entitlement_result(@transport.entitlement_request(timeout: timeout).run)
      end
    end

    # Classify many addresses in as few requests as possible.
    #
    # Bogons are answered locally and cached answers are reused; everything else
    # goes to the batch endpoint in chunks of up to 1000 addresses and 3 MB, with
    # at most `concurrency` chunks in flight. Keyed by address rather than positional, so
    # duplicates in the input collapse to a single entry and the caller never has
    # to line two lists up. An address that fails carries its error as its value,
    # so one bad entry cannot lose the rest of the answers: the API reports a
    # per-entry failure with the status the single lookup would have answered,
    # and a chunk that fails as a whole marks every address in it. So does an
    # entry whose `cap_reached` is true, whose value is the `:quota_exceeded`
    # {#lookup} would raise, with its {Error#result}, fresh or from the cache.
    # The batch endpoint needs a paid plan: a free-plan key's request of two or
    # more addresses carries a `:bad_request` on each (HTTP 402). A request of
    # one address is answered as its lookup would be. A quota that runs out part
    # way through a batch gives each remaining address a `:quota_exceeded`.
    #
    # @param concurrency [Integer, nil] chunks in flight, for THIS batch only.
    #   Anything but an Integer from 1 is refused as `:bad_request` before any
    #   request, and before a bogon or a cached answer is returned.
    # @param retries [Integer, nil] extra attempts for a failed chunk, for THIS batch only.
    # @param timeout [Numeric, nil] seconds each chunk's attempt may take, for THIS batch only.
    # @param user_agents [Hash{String => String}, nil] the `User-Agent` to send
    #   with each address, keyed by the address as given in `ips`: as
    #   {#lookup}'s `user_agent:`, per address. An address with none, or an empty
    #   one, is looked up plainly. Where two spellings of one address carry
    #   different agents, the first given is sent.
    # @raise [ArgumentError] for `user_agents` that is not a Hash, or an agent in
    #   it that is not a String.
    # @return [Hash{String => Result, Error}] in the order the addresses were given
    def lookup_batch(ips, concurrency: nil, retries: nil, timeout: nil, user_agents: nil)
      limit = concurrency.nil? ? @concurrency : concurrency
      unless concurrency?(limit)
        raise Error.new(:bad_request, "concurrency must be an Integer from 1, not #{limit.inspect}")
      end
      Transport.checked_timeout(timeout) unless timeout.nil?
      Retries.checked_count(retries) unless retries.nil?
      unless user_agents.nil? || user_agents.is_a?(Hash)
        raise ArgumentError, "user_agents must be a Hash of address to agent, not #{user_agents.inspect}"
      end

      # An IPv4-mapped address, or an IPv6 one in any spelling, is sent as the
      # address it carries, once however many of its spellings were asked, and
      # answered under each one asked.
      asked = ips.to_a.uniq
      carried = asked.to_h { |ip| [ip, Bogon.carried(ip)] }
      agents = {}
      asked.each do |ip|
        agent = Transport.checked_user_agent(user_agents&.[](ip))
        agents[carried[ip]] ||= agent unless agent.nil?
      end
      addresses = carried.values.uniq
      answers = {}
      pending = []

      addresses.each do |ip|
        unless Bogon.utf8?(ip)
          answers[ip] = Error.new(:bad_request, "#{ip.inspect} is not an IP address")
          next
        end
        hit = Bogon.bogon?(ip) ? Bogon.result(ip) : @cache&.get(key_of(ip, agents[ip]))
        hit.nil? ? pending << ip : answers[ip] = entry_of(hit)
      end
      # Boarded before any chunk is built, so a lookup arriving meanwhile waits
      # for this batch; an address and agent already in flight is not sent again.
      boarded = {}
      joined = {}
      pending.each do |ip|
        flight, leader = board(key_of(ip, agents[ip]))
        if leader == false
          joined[ip] = flight
        else
          boarded[ip] = flight
        end
      end
      begin
        unless boarded.empty?
          chunks = Transport.batch_chunks(boarded.keys, agents)
          run_batch(chunks, agents, answers, limit, retries || @retries, timeout, boarded)
        end
      ensure
        boarded.each { |ip, flight| unboard(key_of(ip, agents[ip]), flight, :abandoned) unless flight.nil? }
      end
      joined.each { |ip, flight| answers[ip] = joined_answer(ip, agents[ip], flight, retries, timeout) }

      # Reinstated in input order: a hydra settles in completion order, and a
      # caller iterating the hash should see what they passed in.
      asked.to_h { |ip| [ip, answers[carried[ip]]] }
    end

    private

    # In the API's own words, and never with the text given: a visitor may have written it.
    def not_an_address
      Error.new(:bad_request, 'not a valid IP address')
    end

    # Whether `value` can be a batch's concurrency: chunks in flight are counted
    # whole, and a hydra allowed fewer than one runs nothing.
    def concurrency?(value)
      value.is_a?(Integer) && value >= 1
    end

    # What an answer is cached and shared under: the address alone, or the
    # address and the agent sent with it, since that answer carries a verdict
    # the plain one does not.
    def key_of(ip, agent)
      agent.nil? ? ip : [ip, agent]
    end

    # Concurrent misses for one address share ONE request: 5.4.2 sent one per
    # calling thread. The first miss boards the
    # address and every miss after it, a batch's included, waits on its Flight.
    class Flight
      def initialize
        @lock = Mutex.new
        @landed = ConditionVariable.new
        @state = :pending
      end

      # Settles the flight once, for every waiter: :served with a Result,
      # :failed with an Error, or :abandoned when its leader never finished.
      def land(state, value = nil)
        @lock.synchronize do
          next unless @state == :pending

          @state = state
          @value = value
          @landed.broadcast
        end
      end

      # Blocks until the flight lands, then [state, value].
      def wait
        @lock.synchronize do
          @landed.wait(@lock) while @state == :pending
          [@state, @value]
        end
      end
    end

    # [flight, true] when this caller leads the request for `key`, an address
    # or an address and agent, [flight, false] when one is already in flight,
    # and nil without a cache: every lookup is then served, so nothing is shared.
    def board(key)
      return nil if @cache.nil?

      @flights_lock.synchronize do
        existing = @flights[key]
        existing ? [existing, false] : [@flights[key] = Flight.new, true]
      end
    end

    # Takes `key` off the board and lands its flight. Returns `value`.
    def unboard(key, flight, state, value = nil)
      @flights_lock.synchronize { @flights.delete(key) if @flights[key].equal?(flight) }
      flight.land(state, value)
      value
    end

    # Runs the request a flight is waiting on, under the options of the call
    # that leads it. A served answer is cached before it lands; a failure
    # reaches every waiter and is cached for none; and a leader that never
    # finishes - a killed thread, a Timeout.timeout - abandons the flight, so
    # its waiters ask again rather than failing with it.
    def lead(key, flight)
      unboard(key, flight, :served, yield)
    rescue Error => e
      unboard(key, flight, :failed, e)
      raise
    ensure
      unboard(key, flight, :abandoned)
    end

    # What a call hands back for an answer: the answer, or, when it carries
    # `cap_reached`, the `:quota_exceeded` it raises. The cache keeps the answer
    # itself, so each hit raises again.
    def answered(result)
      raise Error.capped(result) if result.cap_reached?

      result
    end

    # A batch entry's value for an answer: the answer, or the error a capped one is.
    def entry_of(result)
      result.cap_reached? ? Error.capped(result) : result
    end

    def fetch(ip, agent, retries, timeout)
      result = Retries.with_retries(retries || @retries) do
        Transport.lookup_result(@transport.lookup_request(ip, timeout: timeout, user_agent: agent).run)
      end
      @cache&.set(key_of(ip, agent), result)
      result
    end

    # One hydra per call, sized for THIS call. Reusing an instance-level hydra
    # would silently cap a per-call concurrency at the client's setting, and
    # would not be safe to drive from two threads either. Each request is one
    # chunk, carrying the agents of that chunk's addresses alone.
    def run_batch(chunks, agents, answers, concurrency, retries, timeout, boarded)
      ForkedProcessError.guard { run_hydra(chunks, agents, answers, concurrency, retries, timeout, boarded) }
    rescue ForkedProcessError => e
      # Nothing was sent, so it is every unanswered address's error.
      chunks.flatten.each do |ip|
        next if answers.key?(ip)

        answers[ip] = e
        unboard(key_of(ip, agents[ip]), boarded[ip], :failed, e) unless boarded[ip].nil?
      end
    end

    def run_hydra(chunks, agents, answers, concurrency, retries, timeout, boarded)
      attempts = Hash.new(0)
      waiting = chunks.dup
      # One round sends until a chunk asks to wait, lets what is in flight finish,
      # and waits with nothing open: a sleep inside a hydra's callback stops every
      # request it holds, which then ran out of time and were sent again.
      until waiting.empty?
        held = []
        due = nil
        hydra = Typhoeus::Hydra.new(max_concurrency: concurrency)
        enqueue = lambda do |chunk|
          sent = chunk.filter_map { |ip| [ip, agents[ip]] if agents.key?(ip) }.to_h
          request = @transport.batch_request(chunk, timeout: timeout, user_agents: sent)
          request.on_complete do |response|
            outcome, delay = settle(chunk, agents, response, attempts, retries)
            if outcome.nil?
              held << chunk
              due = [due, monotonic + delay].compact.max
            end
            outcome&.each do |ip, answer|
              answers[ip] = answer
              flight = boarded[ip]
              state = answer.is_a?(Result) ? :served : :failed
              unboard(key_of(ip, agents[ip]), flight, state, answer) unless flight.nil?
            end
            # Nothing new starts once a chunk waits: the delay is asked of every request.
            enqueue.call(waiting.shift) unless waiting.empty? || !held.empty?
          end
          hydra.queue(request)
        end

        concurrency.times do
          break if waiting.empty?

          enqueue.call(waiting.shift)
        end
        hydra.run
        sleep([due - monotonic, 0].max) unless due.nil?
        waiting = held + waiting
      end
    end

    def monotonic
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end

    # One POST /batch, mapped back onto the addresses it was asked about. A
    # chunk-level failure - the call refused, the transport failing, the retries
    # exhausted - becomes every address's error, exactly as it would have been
    # had each been looked up alone.
    #
    # Answers [outcome, nil], or [nil, seconds] for a chunk to send again after
    # waiting that long.
    def settle(chunk, agents, response, attempts, retries)
      body = Transport.batch_body(response)
      outcome = chunk.to_h do |ip|
        answer = batch_answer(ip, body)
        @cache&.set(key_of(ip, agents[ip]), answer) if answer.is_a?(Result)
        [ip, answer.is_a?(Result) ? entry_of(answer) : answer]
      end
      [outcome, nil]
    rescue Error => e
      return [chunk.to_h { |ip| [ip, e] }, nil] unless e.retryable? && attempts[chunk] < retries

      attempts[chunk] += 1
      [nil, Retries.delay_for(e, attempts[chunk])]
    end

    # What a batch takes for an address another call was fetching: that call's
    # answer or error, or, when its leader never finished, its own lookup.
    def joined_answer(ip, agent, flight, retries, timeout)
      state, value = flight.wait
      return entry_of(value) if state == :served
      return value unless state == :abandoned

      lookup(ip, retries: retries, timeout: timeout, user_agent: agent)
    rescue Error => e
      e
    end

    # Every address lands in exactly one of `results` and `errors`; an address in
    # neither, or with an entry that is not an answer, is the server breaking its
    # own contract, and is reported as that address's error rather than lost.
    def batch_answer(ip, body)
      served = body['results'][ip]
      failed = body['errors'][ip]
      if Transport.conforms?(served, 'LookupResponse')
        Result.new(served)
      elsif Transport.conforms?(failed, 'BatchLookupError')
        Error.from_entry(failed['status'], failed['error'])
      else
        Error.new(:server_error, "the batch answer carried no readable entry for #{ip}", status: 200)
      end
    end
  end
end
