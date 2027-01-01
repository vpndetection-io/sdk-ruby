# frozen_string_literal: true

require 'cgi'
require 'json'
require 'uri'

module VPNDetection
  # The generated wire client, with the three things it gets wrong for this API
  # corrected in one place.
  class Transport < ApiClient
    # A request's `run`, with Ethon's refusal of a forked libcurl raised as this
    # library's own error. The batch's hydra is guarded where it runs.
    module ForkGuard
      def run
        ForkedProcessError.guard { super }
      end
    end
    private_constant :ForkGuard

    # The same path template the generated LookupWireApi holds. Both are asserted
    # against each other in the test suite, because the batch builds its own
    # requests to queue them on a hydra and cannot go through the generated
    # method, which runs each request as it builds it.
    LOOKUP_PATH = '/{ip}'
    MYIP_PATH = '/myip'
    ENTITLEMENT_PATH = '/api/v1/entitlement'
    BATCH_PATH = '/batch'

    # The longest `timeout` curl holds, in whole seconds: INT_MAX / 1000, about
    # 24.8 days. libcurl refuses a longer one, and any negative, and Ethon ignores
    # the refusal, so the call would run with no bound at all. Not 2**31 - 1 ms:
    # Typhoeus rounds a fraction UP to a whole second, so 2147483.001 reached
    # libcurl as 2147484 and failed every call with a raw Ethon::Errors::SetOption.
    LONGEST_TIMEOUT = 2_147_483

    # The longest body POST /batch reads: a longer one is refused whole, with a 413.
    BATCH_MAX_BYTES = 3 * 1024 * 1024
    # A batch's body before any entry is in it.
    BATCH_ENVELOPE = '{"ips":[],"user_agents":{}}'
    private_constant :BATCH_MAX_BYTES, :BATCH_ENVELOPE

    # `timeout`, once it is a bound curl can hold: seconds, 0 for none. Refused
    # where it is set, because nothing downstream refuses it: a negative ran with
    # no bound, and NaN, Infinity, a number past curl's ceiling or a string failed
    # every call with an error from Ruby, FFI or Ethon that names none of this.
    # NaN fails both comparisons, and an infinity one of them.
    def self.checked_timeout(timeout)
      return timeout if timeout.is_a?(Numeric) && timeout.real? && timeout >= 0 && timeout <= LONGEST_TIMEOUT

      raise ArgumentError,
            "timeout must be a number of seconds from 0 (no bound) to #{LONGEST_TIMEOUT}, not #{timeout.inspect}"
    end

    # `text` as the UTF-8 a JSON body holds, each byte that is none of it
    # replaced. A string that names another encoding is converted from it. A
    # binary one, which Rack hands over, is read as UTF-8, and so is one tagged
    # US-ASCII, as a process under `LANG=C` reads a file, or one Ruby has no
    # converter for, UTF-7 say.
    def self.utf8(text)
      text = text.to_s
      unless [Encoding::UTF_8, Encoding::BINARY, Encoding::US_ASCII].include?(text.encoding)
        begin
          return text.encode(Encoding::UTF_8, invalid: :replace, undef: :replace)
        rescue Encoding::ConverterNotFoundError
          # Read as UTF-8 below.
        end
      end

      text = text.dup.force_encoding(Encoding::UTF_8)
      text.valid_encoding? ? text : text.scrub
    end

    # The key as sent: trimmed, and nil when nothing is left. Through 5.10.1 a key
    # of blanks went out as `Authorization: Bearer` and a padded one padded, and
    # curl passed a control character on, so a key ending in a CR LF and a line
    # of its own wrote that line onto the wire as a header. Refused where it is
    # set, without the key in the message, since the key is a secret.
    def self.checked_key(api_key)
      return nil if api_key.nil?
      # `strip` and the match below raised Ruby's own encoding errors for these.
      unless Bogon.readable?(api_key.to_s)
        raise ArgumentError, 'api_key must be text in UTF-8 or another ASCII-compatible encoding'
      end

      key = api_key.to_s.strip
      raise ArgumentError, 'api_key must not contain a control character' if key.match?(/[[:cntrl:]]/)

      key.empty? ? nil : key
    end

    # `base_url` parsed. The parser's error quotes the URL and a logger prints it,
    # so a URL that may hold a login is refused without it, and without that error
    # as its cause.
    def self.parsed_base_url(base_url)
      # The parser's error for these named no option and quoted the whole URL.
      unless Bogon.readable?(base_url.to_s)
        raise ArgumentError, 'base_url must be an http or https URL in UTF-8 or another ASCII-compatible encoding'
      end

      URI.parse(base_url)
    rescue URI::InvalidURIError
      raise unless base_url.to_s.match?(/@|%40/)

      raise URI::InvalidURIError, 'base_url is not a URL', cause: nil
    end

    # A raw /, ? or # in a password ends the host early: `https://alice:123/456@host` names the
    # host `alice` and port 123, and the API key would go there. So no `@` is taken past the host,
    # where one written on purpose is `%40`. No word of the URL is repeated.
    def self.refuse_login_past_host(uri)
      return unless "#{uri.path}#{uri.query}#{uri.fragment}".include?('@')

      raise ArgumentError, 'base_url must be an http or https URL with no @ after its host: percent-encode a ' \
                           '/, ? or # in its password, and write an @ in its path as %40'
    end

    # The generated Configuration applies EVERY security scheme the spec lists,
    # so a client with no key in code would send `Authorization: Bearer ` and an
    # empty `apikey` query parameter: credentials nobody gave, though the API
    # reads both as no key.
    class Config < Configuration
      # Without the key, which the default one printed with every other member.
      def inspect
        "#<#{self.class.name} base_url=#{base_url.inspect}>"
      end

      # A caller can ask Active Support for just the access token with :only.
      # @api private
      def as_json(_options = nil)
        { 'base_url' => base_url }
      end

      def initialize(api_key: nil, base_url: DEFAULT_BASE_URL, timeout: DEFAULT_TIMEOUT)
        super()
        uri = Transport.parsed_base_url(base_url)
        # Without the URL, which may hold a login.
        unless uri.is_a?(URI::HTTP) && !uri.host.to_s.empty?
          raise ArgumentError, 'base_url must be an http or https URL, such as https://api.vpndetection.io'
        end
        Transport.refuse_login_past_host(uri)
        # Taken, it failed every lookup, and a middleware then let every visitor through.
        raise ArgumentError, 'base_url must use a port above 0' if uri.port.zero?
        raise ArgumentError, 'base_url must be an http or https URL with a port of 65535 or below' if uri.port > 65_535
        self.scheme = uri.scheme
        self.host = uri.port == uri.default_port ? uri.host : "#{uri.host}:#{uri.port}"
        self.base_path = uri.path
        self.access_token = Transport.checked_key(api_key)
        # nil is unset, as it is on every call: the default, never no bound. 0 is curl's no bound.
        self.timeout = timeout.nil? ? DEFAULT_TIMEOUT : Transport.checked_timeout(timeout)
      end

      def auth_settings
        token = access_token.to_s.strip
        return {} if token.empty?

        {
          'bearerAuth' => {
            type: 'bearer', in: 'header', key: 'Authorization',
            value: "Bearer #{token}"
          }
        }
      end
    end

    def initialize(config = Config.new)
      super
      @default_headers['User-Agent'] = "vpndetection-ruby/#{VERSION}"
    end

    # The base URL alone. A client, its `database` and `oauth` and the middleware
    # core each hold one of these, and printing any of them printed the API key.
    def inspect
      "#<#{self.class.name} base_url=#{@config.base_url.inspect}>"
    end

    # Keep request headers out of JSON too.
    # @api private
    def as_json(_options = nil)
      { 'base_url' => @config.base_url }
    end

    # `follow_location = opts[:follow_location] || true` in the generated client
    # is true for every value it can be given, so the database download's 302
    # would be chased and a multi-gigabyte dataset read into memory. Nothing
    # this API serves is meant to be followed.
    #
    # `opts[:timeout]` is a per-call override of the configured bound, which the
    # generated client would otherwise apply to every request it builds.
    def build_request(http_method, path, opts = {})
      request = super
      request.options[:followlocation] = false
      request.options[:timeout] = Transport.checked_timeout(opts[:timeout]) unless opts[:timeout].nil?
      request.extend(ForkGuard)
    end

    # A 2xx the generated client cannot read as the answer it promises is the
    # server's fault, and a retryable :server_error, as it is on the OAuth calls:
    # a proxy's HTML page, a cut-off or empty body, or an object missing a member
    # the spec requires. The generated reader raised a RuntimeError, a
    # JSON::ParserError or an ArgumentError for those, none of them retried, and
    # handed an empty or non-object body back as nil, as if it were the answer.
    #
    # Every member present is checked against the type the spec gives it, at any
    # depth, before the answer is handed back: the generated reader converts with
    # `to_i`, so `"version":"x"` came back as 0 and `"version":"3"` as 3, and it
    # skips a list member sent as null, so `"versions": null` came back as nil
    # (5.9.0, measured 2026-10-20).
    def deserialize(response, return_type)
      data = super
      raise Error.new(:server_error, "the API answered with no #{return_type}", status: response.code) if data.nil?

      Transport.check_type!(JSON.parse(response.body.to_s), return_type.to_s, 'the answer')
      data
    rescue Error
      raise
    rescue StandardError => e
      raise Error.new(:server_error, "could not read the answer as #{return_type}: #{e.message}",
                      status: response.code)
    end

    # A GET for the presigned link the download endpoint hands out.
    #
    # Built here rather than through {#build_request} so it carries NO
    # credential: the presigned URL authorizes itself, and forwarding the API key
    # would hand it to a host with no business holding it. Redirects ARE followed,
    # unlike every other request this client makes, because this one IS the far
    # side of a redirect; the guard exists to stop the API's own 302 pulling a
    # dataset into memory, not to stop object storage from moving a bucket.
    #
    # The whole-request timeout is dropped and only the connect phase is bounded.
    # A bound that suits a lookup is the wrong one on 1.79 GB.
    def storage_request(url)
      options = {
        method: :get,
        headers: { 'User-Agent' => @default_headers['User-Agent'] },
        followlocation: true,
        maxredirs: 5,
        connecttimeout: @config.timeout,
        ssl_verifypeer: @config.verify_ssl,
        ssl_verifyhost: @config.verify_ssl_host ? 2 : 0,
      }
      options[:cainfo] = @config.ssl_ca_cert if @config.ssl_ca_cert
      Typhoeus::Request.new(url, options).extend(ForkGuard)
    end

    # `user_agent` goes as the query parameter only when there is one: nil or
    # empty is none. Built here rather than by the generated LookupWireApi, which
    # refuses an agent past the spec's 1024 characters that the API itself cuts
    # there and answers.
    def lookup_request(ip, timeout: nil, user_agent: nil)
      build_request(
        :GET, LOOKUP_PATH.sub('{ip}', CGI.escape(ip.to_s)),
        query_params: user_agent ? { user_agent: user_agent } : {},
        header_params: { 'Accept' => 'application/json' },
        auth_names: %w[bearerAuth apiKeyHeader apiKeyQuery],
        timeout: timeout,
      )
    end

    def myip_request(timeout: nil, user_agent: nil)
      build_request(
        :GET, MYIP_PATH,
        query_params: user_agent ? { user_agent: user_agent } : {},
        header_params: { 'Accept' => 'application/json' },
        auth_names: %w[bearerAuth apiKeyHeader apiKeyQuery],
        timeout: timeout,
      )
    end

    def entitlement_request(timeout: nil)
      build_request(
        :GET, ENTITLEMENT_PATH,
        header_params: { 'Accept' => 'application/json' },
        auth_names: %w[bearerAuth apiKeyHeader apiKeyQuery],
        timeout: timeout,
      )
    end

    # A request to the authorization server, which carries NO credential whatever
    # this client was built with: these endpoints have no use for the API key, and
    # on the token endpoint an `Authorization` header reads as client
    # authentication, which a public client does not have.
    #
    # The form is encoded here rather than by curl, so a `+` in a value leaves as
    # `%2B` and never arrives as a space.
    def oauth_request(http_method, path, form: nil, json: nil, timeout: nil)
      headers = { 'Accept' => 'application/json' }
      headers['Content-Type'] = 'application/x-www-form-urlencoded' unless form.nil?
      headers['Content-Type'] = 'application/json' unless json.nil?
      request = build_request(http_method, path, header_params: headers, auth_names: [], timeout: timeout)
      request.options[:body] = URI.encode_www_form(form) unless form.nil?
      request.options[:body] = JSON.generate(json) unless json.nil?
      request
    end

    # The one request with a body: the batch. `user_agents`, keyed by each
    # address as it is in `ips`, is sent only when it holds an entry, never as
    # `{}`: the spec types it an object, never null or empty.
    def batch_request(ips, timeout: nil, user_agents: nil)
      body = { ips: ips.map { |ip| Transport.utf8(ip) } }
      # An agent holding a byte that is no UTF-8 would raise out of the whole batch.
      unless user_agents.nil? || user_agents.empty?
        body[:user_agents] = user_agents.to_h { |ip, agent| [Transport.utf8(ip), Transport.utf8(agent)] }
      end
      build_request(
        :POST, BATCH_PATH,
        header_params: { 'Accept' => 'application/json', 'Content-Type' => 'application/json' },
        # Written here, as batch_chunks measures it: ActiveSupport's `to_json` escapes more.
        body: JSON.generate(body),
        auth_names: %w[bearerAuth apiKeyHeader apiKeyQuery],
        timeout: timeout,
      )
    end

    # The addresses of each request a batch is sent in: at most BATCH_MAX of them and a body the API
    # reads, so an over-long line never fails the others. One too long on its own is sent alone, and the
    # API's 413 is its error. Measured entry by entry, since a whole batch of long lines is enormous.
    def self.batch_chunks(ips, agents)
      chunks = []
      chunk = []
      bytes = BATCH_ENVELOPE.bytesize
      ips.each do |ip|
        # Its text and a comma in `ips`, and the text again beside its agent in `user_agents`.
        text = json_bytes(ip)
        entry = text + 1
        entry += text + json_bytes(agents[ip]) + 2 if agents.key?(ip)
        if chunk.length == BATCH_MAX || (!chunk.empty? && bytes + entry > BATCH_MAX_BYTES)
          chunks << chunk
          chunk = []
          bytes = BATCH_ENVELOPE.bytesize
        end
        chunk << ip
        bytes += entry
      end
      chunks << chunk unless chunk.empty?
      chunks
    end

    # The bytes a string takes in a body, escaping counted. One longer than any body is not serialized.
    def self.json_bytes(value)
      text = utf8(value)
      text.bytesize > BATCH_MAX_BYTES ? text.bytesize : JSON.generate(text).bytesize
    end
    private_class_method :json_bytes

    # `value` as text a request can carry: a UTF-16 one is sent as its UTF-8
    # text, and raised Encoding::CompatibilityError as it was.
    def self.sendable(value)
      text = value.to_s
      text.encoding.ascii_compatible? ? text : utf8(text)
    end

    # The agent a call sends: nil for none, which an empty one is, as the API
    # reads `user_agent=`. Anything but a String or nil is refused, since its
    # text would be sent as the agent. It is sent as UTF-8, whatever it was
    # tagged. One past the spec's 1024 characters is sent whole: the API cuts it
    # there and answers.
    def self.checked_user_agent(user_agent)
      return nil if user_agent.nil?
      raise ArgumentError, "user_agent must be a String, not #{user_agent.inspect}" unless user_agent.is_a?(String)

      user_agent.empty? ? nil : utf8(user_agent)
    end

    def self.entitlement_result(response)
      raise Error.from_transport(response) if transport_failure?(response)
      raise Error.from_status(response.code, response.headers, response.body) unless response.success?

      body = parse_object(response)
      begin
        check_type!(body, 'Entitlement', 'the answer')
        Entitlement.build_from_hash(body)
      rescue StandardError => e
        raise Error.new(:server_error, "could not read the answer as Entitlement: #{e.message}",
                        status: response.code)
      end
    end

    def self.lookup_result(response)
      raise Error.from_transport(response) if transport_failure?(response)
      raise Error.from_status(response.code, response.headers, response.body) unless response.success?

      body = parse_object(response)
      begin
        check_type!(body, 'LookupResponse', 'the answer')
      rescue TypeError => e
        raise Error.new(:server_error, "could not read the answer as LookupResponse: #{e.message}",
                        status: response.code)
      end
      Result.new(body)
    end

    # Whether a parsed value is the generated `type`: a batch entry that is not
    # is that address's error alone.
    def self.conforms?(value, type)
      check_type!(value, type, 'the entry')
    rescue TypeError
      false
    end

    # The two maps of a batch answer, each present even when empty. An answer
    # carrying neither, or one that is no object, is unreadable as a whole, and
    # is retried as one.
    def self.batch_body(response)
      raise Error.from_transport(response) if transport_failure?(response)
      raise Error.from_status(response.code, response.headers, response.body) unless response.success?

      body = parse_object(response)
      maps = %w[results errors].select { |name| body.key?(name) }
      unless !maps.empty? && maps.all? { |name| body[name].is_a?(Hash) }
        raise Error.new(:server_error, 'the batch answer carried no results and errors object',
                        status: response.code)
      end

      { 'results' => body.fetch('results', {}), 'errors' => body.fetch('errors', {}) }
    end

    # The JSON object a 2xx OAuth answer carries. A refusal the authorization
    # server words as an RFC 6749 error raises that; anything else that is not a
    # 2xx raises the ordinary error its status maps to.
    def self.oauth_object(response)
      oauth_success!(response)
      parse_object(response)
    end

    def self.oauth_success!(response)
      raise Error.from_transport(response) if transport_failure?(response)
      return if response.success?

      raise oauth_refusal(response) || Error.from_status(response.code, response.headers, response.body)
    end

    # Only a 4xx whose body is a JSON object with a STRING `error` is the
    # authorization server's own refusal. A 5xx is an outage whatever its body
    # says, and a gateway's page names no OAuth code at all.
    def self.oauth_refusal(response)
      return nil unless (400..499).cover?(response.code)

      body = JSON.parse(response.body.to_s)
      return nil unless body.is_a?(Hash) && body['error'].is_a?(String)

      description = body['error_description'].is_a?(String) ? body['error_description'] : nil
      OauthRequestError.for_code(body['error'], description, status: response.code, headers: response.headers)
    rescue JSON::ParserError
      nil
    end

    def self.transport_failure?(response)
      response.timed_out? || response.code.to_i.zero?
    end

    def self.parse_object(response)
      body = JSON.parse(response.body.to_s)
      return body if body.is_a?(Hash)

      raise Error.new(:server_error, 'the API answered with something other than an object',
                      status: response.code)
    rescue JSON::ParserError => e
      raise Error.new(:server_error, "could not parse the response body: #{e.message}",
                      status: response.code)
    end

    private_class_method :transport_failure?, :parse_object, :oauth_refusal

    # The members the spec requires of each answer a lookup, a batch, the
    # entitlement or a database call reads. Each must be there, and not null
    # unless the spec makes it nullable. Every lookup carries `ip`, and a detail's members are as
    # optional as the plan makes them.
    # test/client_test.rb holds this to spec/openapi.yaml.
    REQUIRED = {
      'LookupResponse' => %i[ip],
      'VpnDetail' => [],
      'ClassDetail' => [],
      'BotDetail' => [],
      'ProxyDetail' => [],
      'IspproxyDetail' => [],
      'PubproxyDetail' => [],
      'CarrierDetail' => [],
      'SatelliteDetail' => [],
      'SshDetail' => [],
      'SmtpDetail' => [],
      'WebDetail' => %i[port tls_ok session_ok status_code server location title cert_subject_cn
                        cert_subject_o cert_issuer_dn cert_browser_trusted tls_version first_seen last_seen],
      'DnsResolverDetail' => [],
      'BitTorrentDetail' => [],
      'Location' => %i[continent continent_name country country_name timezone currency_code currency_name
                       currency_symbol flag_emoji flag_unicode],
      'Asn' => %i[asn name domain prefix country rpki_status],
      'Company' => %i[name domain],
      'AbuseContact' => %i[email],
      'UserAgentVerdict' => %i[agent kind verdict],
      'BatchLookupError' => %i[status error],
      'Entitlement' => %i[org_id apikey plan usage],
      'EntitlementApikey' => %i[id expires allowed_cidrs],
      'EntitlementPlan' => %i[key name tier],
      'EntitlementUsage' => %i[requests quota hard_limit window_start window_end],
      'DatabaseList' => %i[databases],
      'Database' => %i[base name summary license_type starts expires renews_at notice_due_at in_term standing
                       open versions],
      'DatabaseVersion' => %i[id version formats],
      'DatabaseFormatSize' => %i[format bytes],
      'DatabaseMetadata' => %i[id updated entries schema],
      'DatabaseMetadataColumn' => %i[name type],
      'DatabaseChecksumsResponse' => %i[id format checksums],
      'DbChecksums' => %i[md5 sha1 sha256 sha512],
      'DownloadList' => %i[downloads],
      'Download' => %i[dataset_id format outcome sample open bytes http_status apikey_id client_ip user_agent
                       created],
    }.freeze

    # Optional members refused as null: a plan leaves a member out and never sends it null, so a
    # null is no answer, and `included?` would say the plan has it. That is every member a lookup
    # does not require, at any depth.
    NEVER_NULL = %w[
      LookupResponse VpnDetail ClassDetail BotDetail ProxyDetail IspproxyDetail PubproxyDetail
      CarrierDetail SatelliteDetail SshDetail SmtpDetail WebDetail DnsResolverDetail BitTorrentDetail
      Location Asn Company AbuseContact UserAgentVerdict
    ].to_h { |name| [name, (VPNDetection.const_get(name).openapi_types.keys - REQUIRED.fetch(name)).freeze] }.freeze

    # RFC 3339's full-date, the spec's `date`, and its date-time, the spec's
    # `date-time`, its `T` and `Z` in either case, as RFC 3339 allows: through
    # 5.11.1 a lowercase one failed the call. Anything else reached the
    # generated reader's Date.parse or Time.parse, which read "monday" as this
    # week's, "10:00" as today in the process's zone and 30 February as 2 March,
    # or a lookup's detail handed it back as served (5.10.0, measured 2026-10-21).
    RFC3339_DATE = /\A(\d{4})-(\d{2})-(\d{2})\z/
    RFC3339_DATE_TIME = /\A(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:[Zz]|[+-](\d{2}):(\d{2}))\z/

    # A date in the form its type names, on a day and at a time that exist: an
    # hour of 24 rolls over the way a missing day does.
    def self.date?(value, type)
      m = (type == 'Date' ? RFC3339_DATE : RFC3339_DATE_TIME).match(value)
      return false unless m && Date.valid_date?(m[1].to_i, m[2].to_i, m[3].to_i)

      type == 'Date' || (m[4].to_i < 24 && m[5].to_i < 60 && m[6].to_i < 60 && m[7].to_i < 24 && m[8].to_i < 60)
    end

    # True when the parsed `value` has the generated `type`, a model's members
    # recursively; raises TypeError naming where it does not. No list entry or
    # map value the spec describes may be null: through 5.9.0 one came back as
    # nil, or as 0 in `size`, and a lookup's `"is_hosting": "yes"` came back as
    # the answer.
    def self.check_type!(value, type, where)
      raise TypeError, "#{where} is null" if value.nil?

      typed =
        case type
        when 'String' then value.is_a?(String)
        when 'Date', 'Time' then value.is_a?(String) && date?(value, type)
        when 'Integer' then value.is_a?(Integer)
        when 'Float' then value.is_a?(Numeric)
        when 'Boolean' then [true, false].include?(value)
        # The spec's `type: object`, a sample row: through 5.11.2 a row of 1, "x"
        # or [] came back as the answer.
        when 'Object' then value.is_a?(Hash)
        when /\AArray<(?<inner>.+)>\z/
          inner = Regexp.last_match(:inner)
          value.is_a?(Array) && value.each_with_index.all? { |v, i| check_type!(v, inner, "#{where}[#{i}]") }
        when /\AHash<String, ?(?<inner>.+)>\z/
          inner = Regexp.last_match(:inner)
          value.is_a?(Hash) && value.all? { |k, v| check_type!(v, inner, "#{where}.#{k}") }
        else
          model = VPNDetection.const_get(type)
          if model.respond_to?(:openapi_types)
            value.is_a?(Hash) && model.openapi_types.all? { |attr, member| check_member!(model, attr, member, value, where) }
          else
            value.is_a?(String) # an enum
          end
        end
      return true if typed

      raise TypeError, "#{where} is not a #{type}"
    end

    # A member absent or null reads as absent, unless the spec requires it, or
    # {NEVER_NULL} lists it and the answer carries it null. One the spec makes
    # nullable may be null and, where it is required, not missing: null says a key
    # never expires or has no limit, and a member left out read as the same.
    def self.check_member!(model, attr, member, value, where)
      key = model.attribute_map[attr].to_s
      return check_type!(value[key], member.to_s, "#{where}.#{key}") unless value[key].nil?

      return true if value.key?(key) && model.openapi_nullable.include?(attr)

      name = model.name.split('::').last
      null_refused = value.key?(key) && NEVER_NULL.fetch(name, []).include?(attr)
      return true unless REQUIRED.fetch(name).include?(attr) || null_refused

      raise TypeError, "#{where}.#{key} is #{value.key?(key) ? 'null' : 'missing'}"
    end

    private_class_method :check_member!
  end
end
