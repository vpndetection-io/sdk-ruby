# frozen_string_literal: true

require 'digest'
require 'logger'
require 'lru_redux'

require_relative 'condition'
require_relative 'crawlers'

module VPNDetection
  # The framework-agnostic half of a web middleware: resolve a client address,
  # classify it, and decide whether the condition matched.
  #
  # An adapter - the vpndetection-rails gem - keeps only the parts that are
  # genuinely framework-shaped and shares everything here, so the shared
  # conformance corpus is asserted once for Ruby rather than once per framework.
  module Middleware
    # What a middleware attached to the request, whether or not it succeeded.
    Lookup = Struct.new(:blocked, :ip, :result, :error, :agent_withheld, keyword_init: true) do
      # Whether the condition matched. Always false when none was configured.
      def blocked?
        blocked == true
      end

      # Whether `allow_bots` is on, the address is public and the request's
      # `User-Agent` named a crawler, but the lookup went without it: the address
      # was past MAX_AGENTS_PER_ADDRESS crawler agents this hour, or the name came
      # after the MAX_AGENT_BYTES an agent is cut to. Read it before taking an
      # answer with no `user_agent` for a plan that serves no verdict, since here
      # none was asked for.
      def agent_withheld?
        agent_withheld == true
      end
    end

    # Enough of an incoming request for a selector to work with, whatever
    # framework it came from. An adapter supplies one of these per request.
    RequestView = Struct.new(:header, :framework_ip, keyword_init: true)

    # Defaults set for a request path rather than for a script: failing open
    # quickly beats holding a visitor while we try again.
    DEFAULT_TIMEOUT = 2.5
    DEFAULT_RETRIES = 0

    # The most crawler agents one address is looked up with while it is remembered.
    MAX_AGENTS_PER_ADDRESS = 4

    # How long an address's crawler agents are remembered, from its first one: the
    # client's default cache TTL.
    AGENTS_TTL = 60 * 60

    # How many addresses' agents are remembered at once.
    AGENTS_MAX_ADDRESSES = 10_000

    # The most of a `User-Agent`, in bytes of UTF-8, the middleware reads and
    # sends: all the API reads of one.
    MAX_AGENT_BYTES = 1024

    # `a.b.c.d:port`, `[v6]:port` or `[v6]`, as some proxies write a visitor's address.
    WITH_PORT = /\A(?:([0-9]{1,3}(?:\.[0-9]{1,3}){3}):[0-9]{1,5}|\[([^\[\]\s]*:[^\[\]\s]*)\](?::[0-9]{1,5})?)\z/
    # Past the longest of those, a zone included, so a visitor's megabytes are never matched.
    MAX_WITH_PORT_BYTES = 128
    private_constant :WITH_PORT, :MAX_WITH_PORT_BYTES

    # The fewest seconds between two lines of one kind that one middleware logs
    # for failed lookups: a spent quota, a refused key and a failure that passes
    # by itself each keep their own.
    LOG_EVERY = 60
    private_constant :AGENTS_TTL, :AGENTS_MAX_ADDRESSES, :LOG_EVERY

    # Whether a `User-Agent` names a crawler, the only kind of agent whose verdict
    # can be `verified` or `spoofed`. It errs toward a match, which costs a lookup.
    # Case is folded for A to Z alone, as the corpus's terms are written.
    def self.names_crawler?(agent)
      lower = agent.b.downcase(:ascii)
      Crawlers::TERMS.any? { |term| lower.include?(term) }
    end

    # The first {MAX_AGENT_BYTES} bytes of `agent`, cut between two characters.
    # A longer one made the lookup's URL too long: the lookup failed, and the
    # request passed a condition that should have refused it.
    def self.cut_agent(agent)
      return agent if agent.bytesize <= MAX_AGENT_BYTES

      # A UTF-8 character is four bytes at most, its later ones 10xxxxxx.
      cut = MAX_AGENT_BYTES
      3.times { cut -= 1 if agent.getbyte(cut) & 0xC0 == 0x80 }
      agent.byteslice(0, cut)
    end

    # `text` without the port and the brackets a proxy wrote around an address, an
    # IPv4-mapped one then as its IPv4 address, and as it stands otherwise: a bare
    # IPv6 address has colons of its own and is never cut.
    # @api private
    def self.without_port(text)
      return text if text.bytesize > MAX_WITH_PORT_BYTES

      found = WITH_PORT.match(text)
      found ? found[1] || Bogon.unmapped(found[2]) : text
    end

    # Reads a request's `User-Agent` where the adapter names no reader: Rack's
    # request has `user_agent`, and so do Sinatra's and Hanami's.
    DEFAULT_USER_AGENT = ->(request) { request.user_agent if request.respond_to?(:user_agent) }

    # Resolve, classify, decide.
    class Core
      # Failed lookups that say something: a key the API refuses, and a failure
      # that passes by itself. A `bad_request` says nothing, since a visitor can
      # cause one, unless it is a 404: the API answers no address with one, so the
      # base URL names no lookup API.
      REFUSED_KEY = %i[unauthorized forbidden].freeze
      PASSING = %i[network server_error rate_limited].freeze
      NO_KEY = 'no API key is set, so a block_condition may never match. Set api_key to a key from ' \
               'https://app.vpndetection.io'
      private_constant :REFUSED_KEY, :PASSING, :NO_KEY

      # Every option {#initialize} reads. Any other key does nothing, and building the
      # middleware warns of it, naming the nearest of these.
      OPTIONS = %i[
        block_condition ip_selector allow_bots fail_closed on_missing_field skip on_warn
        retries logger client api_key base_url timeout
      ].freeze

      # @param default_ip_selector [#call] the framework's own accessor, used
      #   when the caller named none.
      # @param user_agent_of [#call] reads the request's own `User-Agent`, which
      #   `allow_bots: true` sends with the lookup.
      # @param known_options [Array<Symbol>] options an adapter reads itself, so
      #   they are no strays here: the Rails adapter's `on_blocked`.
      # @option options [Boolean] :allow_bots (false) send the request's own
      #   `User-Agent` with its lookup when it names a crawler, and never refuse
      #   a request whose answer says `user_agent.verdict` is `verified`,
      #   whatever the condition matches; the answer is still attached. Any other
      #   agent, an absent or an empty header sends none, since the verdict could
      #   only be `not_bot`, and neither does a client address that is not a
      #   public one. One address is looked up with at most
      #   {MAX_AGENTS_PER_ADDRESS} crawler agents an hour: past those, the lookup
      #   sends none, and the request passes as a crawler only where the answer's
      #   `bot.verified` is true. A free key never gets a verdict, nor does a key
      #   whose plan does not answer it, so nothing is let through there, and that
      #   is warned of once under `on_missing_field`.
      # @option options [#error] :logger where a spent quota and a refused key are
      #   logged, at error level (see {#evaluate}), as is a wrong `base_url`; a
      #   Logger on standard error where none is given.
      # @option options [#call] :on_warn receives the middleware's warnings, and
      #   at most once a minute the line saying a lookup failed with `network`,
      #   `server_error` or `rate_limited`. Written to standard error when none
      #   is given.
      #
      # A middleware given no `client` and no `api_key`, or a blank one, is warned
      # of once, when built.
      #
      # A key outside {OPTIONS} and `known_options`, a misspelling or a string where
      # a symbol is read, is no error: it is warned of once, through `on_warn` or
      # standard error as every other warning is, and the middleware builds.
      def initialize(default_ip_selector, user_agent_of = DEFAULT_USER_AGENT, known_options: [], **options)
        Condition.validate!(options[:block_condition])
        @condition = options[:block_condition]
        @selector = callable(options[:ip_selector], :ip_selector) || default_ip_selector
        @allow_bots = options.fetch(:allow_bots, false) == true
        @user_agent_of = user_agent_of
        @agents = @allow_bots ? CrawlerAgents.new : nil
        @fail_closed = options.fetch(:fail_closed, false)
        @on_missing_field = options.fetch(:on_missing_field, :warn)
        @skip = callable(options[:skip], :skip)
        @on_warn = callable(options[:on_warn] || nil, :on_warn)
        # nil is unset: this middleware's 0, not the client's 2 (6.1.0 retried a 500 twice).
        @retries = options[:retries].nil? ? DEFAULT_RETRIES : Retries.checked_count(options[:retries])
        @warned = {}
        @logger = options[:logger] || nil
        unless @logger.nil? || @logger.respond_to?(:error)
          raise ArgumentError, "vpndetection: logger must respond to error, not #{@logger.inspect}"
        end
        @log_lock = Mutex.new
        @logged_at = {}
        # The clock, swapped by the suite so no minute has to pass.
        @clock = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
        @client = options[:client] || Client.new(
          api_key: options[:api_key],
          **{ base_url: options[:base_url] }.compact,
          timeout: options[:timeout].nil? ? DEFAULT_TIMEOUT : options[:timeout]
        )
        warn_once(NO_KEY) if options[:client].nil? && options[:api_key].to_s.strip.empty?
        warn_unknown_options(options, OPTIONS + known_options)
      end

      # Whether a condition was configured at all.
      def blocking?
        !@condition.nil?
      end

      # Keep the addresses remembered for crawler checks out of logs.
      def inspect
        "#<#{self.class.name} blocking=#{blocking?}>"
      end

      # @api private
      def as_json(_options = nil)
        { 'blocking' => blocking? }
      end

      # Classify one request. Answers nil when `skip` claimed it.
      #
      # The selector's address is read without a port or brackets written around
      # it, as some proxies write one: `45.83.91.1:51234` is looked up, and
      # handed back on `Lookup#ip`, as `45.83.91.1`.
      #
      # A failed LOOKUP is not raised: it lands on `Lookup#error` and the
      # request is let through. What CAN raise is a misconfiguration - a
      # condition naming a member the plan does not serve, with
      # `on_missing_field: :raise`.
      #
      # A lookup the client raises `:quota_exceeded` for, a spent quota, is a
      # failed lookup too: nothing is attached, no condition is evaluated, and
      # the request passes unless `fail_closed` refuses it. Every one is also
      # logged at error level, naming `quota_exceeded`, at most once a minute
      # per middleware, since every request it refuses would otherwise log: a
      # key past its quota (a 429 with no answer) and an answer that ever
      # carries `cap_reached` alike. A refused key (`unauthorized`, `forbidden`)
      # is logged at error level too, and `network`, `server_error` and
      # `rate_limited` are warned of, each at most once a minute on a clock of
      # its own. A `bad_request` is logged nowhere, but for a 404: the API answers
      # no address with one, so the base URL is wrong and no request is being
      # checked. That is logged at error level, on the refused key's clock.
      def evaluate(request)
        return nil if @skip&.call(request)

        ip = @selector.call(request).to_s
        # `strip` raises for a byte that is no UTF-8, and the address tests for an
        # encoding such as UTF-16.
        ip = ip.encode(Encoding::UTF_8, invalid: :replace, undef: :replace) unless ip.encoding.ascii_compatible?
        ip = ip.scrub unless ip.valid_encoding?
        ip = Middleware.without_port(ip.strip)
        return unresolved if ip.empty?

        if Bogon.bogon?(ip)
          # Expected in local development. Anywhere else it means a proxy sits
          # in front and its own address is what reached us. Warned once whatever
          # the address: a header a visitor writes can name a new one every time.
          # Named without its zone, which may be any text at all: a visitor would be writing into
          # your log. Escaped too, so no text reaches a terminal as control codes.
          warn_once(
            "resolved the client address as #{Bogon.unzoned(ip).dump[1..-2]}, which is not a public address. If this " \
            'application runs behind a proxy or load balancer, configure its trusted-proxy ' \
            "setting or pass an ip_selector that reads your edge's header.",
            key: :non_public_address
          )
        end

        # A bogon is answered locally, so nothing is sent for it.
        claim = @allow_bots && !Bogon.bogon?(ip) ? claim_agent(ip, request) : nil
        withheld = claim ? claim.agent.nil? : false
        # A name the cut lost claims nothing, as an agent naming no crawler does.
        claim = nil if claim&.cut_off
        agent = claim&.agent
        begin
          result = @client.lookup(ip, retries: @retries, **(agent ? { user_agent: agent } : {}))
        rescue VPNDetection::Error => e
          log_failed_lookup(e, ip)
          return Lookup.new(blocked: @fail_closed, ip: ip, error: e, agent_withheld: withheld)
        end
        decide(ip, result, claim).tap { |lookup| lookup.agent_withheld = withheld }
      end

      private

      # One warning per key that names no option, which did nothing before: a
      # visitor got the page where `block_condition` would have refused them.
      def warn_unknown_options(options, known)
        options.each_key do |key|
          next if known.include?(key)

          warn_once("unknown option #{key.inspect}, which does nothing. #{unknown_option_hint(key, known)}")
        end
      end

      def unknown_option_hint(key, known)
        nearest = nearest_option(key, known)
        return "The options are #{known.join(', ')}." if nearest.nil?

        hint = "Did you mean #{nearest.to_sym.inspect}"
        # `timeout_ms: 2500` read as `timeout: 2500` would hold a visitor for 42 minutes.
        hint += ', which takes seconds' if nearest == 'timeout'
        "#{hint}?"
      end

      # The option nearest `key`, as a String, or nil: `key` itself where it is
      # one written as a String, and else DidYouMean's pick, where the process
      # has it (`--disable-did_you_mean` leaves it out). A suggestion is a
      # courtesy, never a reason an app fails to boot.
      def nearest_option(key, known)
        names = known.map(&:to_s)
        return key.to_s if names.include?(key.to_s)
        return nil unless defined?(::DidYouMean::SpellChecker)

        ::DidYouMean::SpellChecker.new(dictionary: names).correct(key.to_s).first
      rescue StandardError
        nil
      end

      # `value` when it answers `call`, nil when none was given; anything else is
      # refused here, or every request would raise NoMethodError.
      def callable(value, name)
        return value if value.nil? || value.respond_to?(:call)

        raise ArgumentError, "vpndetection: #{name} must respond to call, not #{value.inspect}"
      end

      def unresolved
        warn_once(
          'could not resolve a client address from this request; pass an ip_selector that ' \
          'knows where yours comes from'
        )
        Lookup.new(
          blocked: @fail_closed,
          error: VPNDetection::Error.new(:bad_request, 'no client address on the request')
        )
      end

      # What this request's agent comes to: nil when it names no crawler (or sent
      # none) or `ip` is no address, else a claim whose agent is the one to send,
      # or nil past the address's bound, which every spelling of the address shares,
      # and for one whose name the cut lost.
      def claim_agent(ip, request)
        agent = @user_agent_of.call(request)
        return nil unless agent.is_a?(String) && !agent.empty?

        # Replacing a bad byte takes three bytes in UTF-8. Count them before
        # cutting the header to the size a lookup can carry.
        whole = Transport.utf8(agent)
        agent = Middleware.cut_agent(whole)
        named = Middleware.names_crawler?(agent)
        # The whole agent is read only where the cut dropped some of it.
        return nil unless named || (agent.bytesize < whole.bytesize && Middleware.names_crawler?(whole))

        # A header the selector reads can name any text, of any length, so only a
        # public address is remembered (a bogon never gets here), as it is sent.
        address = Bogon.carried(ip)
        return nil unless Bogon.address?(address)

        named ? Claim.new(@agents.admit(address, agent), false) : Claim.new(nil, true)
      end

      def decide(ip, result, claim)
        report_unanswered_agent(result) unless claim&.agent.nil?
        return Lookup.new(blocked: false, ip: ip, result: result) if @condition.nil?

        report_missing(result, sent: !claim&.agent.nil?)
        Lookup.new(
          blocked: Condition.matches?(@condition, result) && !verified?(result, claim),
          ip: ip,
          result: result
        )
      end

      # Whether `allow_bots` lets this answer through: its agent's operator
      # vouches for the address, or, past the bound, the answer says a crawler's
      # operator does.
      def verified?(result, claim)
        return false if claim.nil?
        return result.bot.is_a?(Hash) && result.bot['verified'] == true if claim.agent.nil?

        result.user_agent.is_a?(Hash) && result.user_agent['verdict'] == 'verified'
      end

      def report_missing(result, sent:)
        return if @on_missing_field == :ignore
        # A bogon is answered locally in the widest shape, which carries every
        # member but `user_agent`, and no agent is sent for it.
        return if result.bogon?

        missing = Condition.missing_members(@condition, result)
        # A request that sent no agent has no verdict to lack, whatever the plan serves.
        missing -= ['user_agent'] if @allow_bots && !sent
        return if missing.empty?

        message = "block_condition names #{missing.join(', ')}, which your plan does not " \
                  'include, so those terms can never match. An absent member means "not in ' \
                  'your plan", not "checked, and no".'
        if missing.include?('user_agent') && !@allow_bots
          message += ' user_agent is answered only to a lookup that sends one, which allow_bots does.'
        end
        report(message)
      end

      # An agent went with the lookup and the served answer carries no verdict:
      # a free key is never answered one, nor is a key whose plan does not include it,
      # so allow_bots lets no crawler through.
      def report_unanswered_agent(result)
        return if @on_missing_field == :ignore || result.included?(:user_agent)

        report('allow_bots sends the request\'s User-Agent, but the answer carries no user_agent ' \
               'verdict, which your plan does not include, so no crawler is let through. A key whose ' \
               'plan includes it is answered one.')
      end

      # A failed lookup lets the request through, so each kind the site can act
      # on, or should know of, is said, never once per request.
      def log_failed_lookup(error, ip)
        case error.kind
        when :quota_exceeded then log_quota_exceeded(error)
        # A zone is sent in the path and a visitor can write it, so a gateway's 404
        # for one says nothing about the base URL.
        when :bad_request then log_not_found if error.status == 404 && !Bogon.carried(ip).include?('%')
        when *REFUSED_KEY then log_refused_key(error.kind)
        when *PASSING then log_passing_failure(error.kind)
        end
        log_forked(error) if error.is_a?(ForkedProcessError)
      end

      # It never passes, so the cause and the ways out are said once beside the
      # line above, as an error. The words are this library's own.
      def log_forked(error)
        return if @forked_said

        @forked_said = true
        log_error(error.message)
      end

      # A spent quota, whether the answer came capped (the error carries it) or
      # as a 429 with none.
      def log_quota_exceeded(error)
        return unless log_due?(:quota)

        log_error("lookups are failing with #{error.kind}: #{error.message}. Until the organization's " \
                  "quota resets or its overage cap is raised, each request is #{outcome} with no answer attached.")
      end

      # No word of the error's message, the address or the request: each can hold
      # text someone else wrote.
      def log_refused_key(kind)
        return unless log_due?(:refused_key)

        log_error("a lookup raised #{kind}: the API refused this API key, so requests are not being checked. " \
                  "This one was #{outcome}, with nothing attached. Set an api_key that works (logged at most " \
                  'once a minute).')
      end

      # The API answers no address with a 404, so every lookup is failing. Neither
      # the URL nor any word of the answer is said.
      def log_not_found
        return unless log_due?(:refused_key)

        log_error('a lookup raised bad_request with status 404, which the API never answers an address with: ' \
                  "check base_url, since requests are not being checked. This one was #{outcome}, with nothing " \
                  'attached (logged at most once a minute).')
      end

      # Past any warn-once: it is worth a line a minute for as long as it lasts.
      def log_passing_failure(kind)
        return unless log_due?(:passing)

        say("a lookup raised #{kind}, so this request was #{outcome} without being checked (logged at most " \
            'once a minute).')
      end

      def outcome
        @fail_closed ? 'refused' : 'let through'
      end

      # Whether a minute has passed since this middleware last logged this kind.
      def log_due?(kind)
        @log_lock.synchronize do
          now = @clock.call
          return false if @logged_at[kind] && now - @logged_at[kind] < LOG_EVERY

          @logged_at[kind] = now
          true
        end
      end

      def log_error(message)
        (@logger ||= Logger.new($stderr, progname: 'vpndetection')).error(message)
      end

      def say(message)
        @on_warn ? @on_warn.call(message) : Kernel.warn("[vpndetection] #{message}")
      end

      def report(message)
        raise ArgumentError, "vpndetection: #{message}" if @on_missing_field == :raise

        warn_once(message)
      end

      # A misconfiguration is the same on every request, so saying so once is a
      # warning and saying so a million times is an outage of its own. A message
      # holding anything a visitor writes needs a `key` of its own.
      def warn_once(message, key: message)
        return if @warned[key]

        @warned[key] = true
        say(message)
      end
    end

    # A crawler's agent as one request makes it: `agent` is what the lookup sends,
    # nil once the address is past its bound or, `cut_off`, where the cut lost the
    # crawler's name.
    Claim = Struct.new(:agent, :cut_off)
    private_constant :Claim

    # The crawler agents each address was looked up with. An address claiming more
    # than MAX_AGENTS_PER_ADDRESS of them in an hour sends none past those, so a
    # visitor inventing an agent per request spends at most that many lookups.
    #
    # The key is a public address's own text and an agent is kept as its digest,
    # so what an entry costs in memory is bounded whatever a visitor sends. Adding
    # one changes the stored list in place, which leaves the address's hour
    # running from its first.
    class CrawlerAgents
      def initialize
        @seen = LruRedux::TTL::Cache.new(AGENTS_MAX_ADDRESSES, AGENTS_TTL)
        @lock = Mutex.new
      end

      # The agent to send for `ip`, or nil once the address has its bound.
      def admit(ip, agent)
        digest = Digest::SHA256.digest(agent)
        @lock.synchronize do
          known = @seen[ip]
          if known.nil?
            @seen[ip] = [digest]
          elsif !known.include?(digest)
            return nil if known.length >= MAX_AGENTS_PER_ADDRESS

            known << digest
          end
          agent
        end
      end
    end
    private_constant :CrawlerAgents

    # The shared client-address selectors, bound to one framework's request type.
    #
    # There is no portable default: a framework's own accessor may return the
    # socket peer, or may already have walked a proxy chain, depending on the
    # framework and on how the application configured it.
    class Selectors
      def initialize(&view)
        @view = view
      end

      # The framework's own client-address accessor.
      def default
        ->(request) { @view.call(request).framework_ip.call }
      end

      # The request's own `User-Agent` header, which `allow_bots` sends.
      def user_agent
        ->(request) { @view.call(request).header.call('User-Agent') }
      end

      # An address from `X-Forwarded-For`.
      #
      # The LEFT-MOST entry (depth 0) is whatever the caller sent, because
      # proxies append to this header, so a visitor who sets it themselves
      # appears first and this returns their forgery. It is only trustworthy
      # when an edge you control overwrites the header. When you know how many
      # proxies sit in front, count from the right: depth 1 is the address your
      # nearest proxy saw.
      def xff(depth = 0)
        lambda do |request|
          seen = @view.call(request)
          # As UTF-8, each byte that is none of it replaced: `split` raises for one.
          chain = Transport.utf8(seen.header.call('X-Forwarded-For')).split(',').map(&:strip).reject(&:empty?)
          next seen.framework_ip.call if chain.empty?
          next chain.first if depth <= 0 || depth > chain.length

          chain[-depth]
        end
      end

      # An address from a single-value header your edge writes -
      # `header('CF-Connecting-IP')` behind Cloudflare. Falls back to the
      # framework's accessor when the header is absent.
      def header(name)
        lambda do |request|
          seen = @view.call(request)
          value = Transport.utf8(seen.header.call(name)).strip
          value.empty? ? seen.framework_ip.call : value
        end
      end
    end
  end
end
