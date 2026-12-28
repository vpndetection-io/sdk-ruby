# [<img src="https://s3.vpndetection.io/vpndetection-public/brand/mark.svg" alt="VPNDetection" height="28"/>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-ruby) VPNDetection Ruby Client Library

[![gem](https://img.shields.io/gem/v/vpndetection.svg)](https://rubygems.org/gems/vpndetection)
[![license](https://img.shields.io/github/license/vpndetection-io/sdk-ruby.svg)](LICENSE)

Check the IP address behind a sign-up or a background job from Ruby: a VPN, a proxy, Tor, a relay or a server, with answers cached for an hour. This is the official gem of [VPNDetection](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-ruby), an API that says what stands behind an address and leaves the decision to you.

## Getting Started

```bash
gem install vpndetection
```

It needs Ruby 3.3 or newer, and libcurl, which slim Docker images leave out. There `require` stops with `Could not open library 'libcurl'`, and installing the `curl` package fixes it, on Alpine too. The code reads your API key from `VPNDETECTION_API_KEY`. [The free one](https://app.vpndetection.io/auth/signup?utm_source=readme&utm_medium=referral&utm_campaign=sdk-ruby) takes no card.

A restaurant that reviews itself may well do it through a VPN, so that the address behind the five stars isn't its own. This Sidekiq job looks at each review before anybody can read it:

```ruby
require 'sidekiq'
require 'vpndetection'

VPN = VPNDetection::Client.new(api_key: ENV.fetch('VPNDETECTION_API_KEY'))

class JudgeReview
  include Sidekiq::Job

  def perform(review_id, address)
    Review.find(review_id).update!(outcome: decide(address))
  end

  def decide(address)
    visitor = VPN.lookup(address)
    return 'allow' if visitor.relay?
    return 'ask' if visitor.tor? || visitor.vpn?

    'allow'
  rescue VPNDetection::Error => e
    raise if e.retryable?

    logger.error "review not checked: #{e.kind}"
    'record'
  end
end
```

In a console, with the address of a Proton VPN server in Dublin:

```ruby
JudgeReview.new.decide('79.127.145.69') # => "ask"
```

That writer is asked what was on the bill, and the review goes up with the answer. A diner on iCloud Private Relay is asked nothing, since their iPhone hides its address from every site they open. It says nothing about the dinner, so `relay?` is read first.

If a lookup fails and another try may help, the job raises, and Sidekiq runs it again after some 20 seconds, then after longer and longer waits. If trying again can't help, the review goes up marked `record` and your log says why. Give the job the visitor's address, `request.remote_ip` in Rails, and [make sure that it isn't your proxy's](https://docs.vpndetection.io/get-started/visitor-address?utm_source=readme&utm_medium=referral&utm_campaign=sdk-ruby).

On a free key you learn about VPNs, Tor and relays, plus the country and the network. The VPN's name takes [a paid plan](https://vpndetection.io/pricing?utm_source=readme&utm_medium=referral&utm_campaign=sdk-ruby), as do proxies and servers.

## `nil` and `false` look the same

Ask a free key whether an address is a server and you get `nil`, since nobody checked. An `if` takes that for a no, so a rule on `is_hosting` never fires and never complains. Every flag can be read in three ways:

```ruby
visitor = VPN.lookup('79.127.145.69')

visitor.is_hosting             # nil on a free key, true on a plan that answers it
visitor.hosting?               # false on a free key, where nil has become a no
visitor.included?(:is_hosting) # false on a free key, since the field isn't there
```

`hosting?` is the one for a rule, once you know that your plan has the field. Ask `included?` in a deploy script, or look it up under [plans and fields](https://docs.vpndetection.io/get-started/plans-and-fields?utm_source=readme&utm_medium=referral&utm_campaign=sdk-ruby#a-missing-field-is-not-false).

What stands behind a flag is a plain hash, frozen, with strings for keys. Two habits go wrong with it:

```ruby
visitor.location[:country]        # nil for everybody, because the key is 'country'
visitor.vpn['provider_name']      # NoMethodError on a free key, where vpn is nil
visitor.vpn&.dig('provider_name') # nil there, and "Proton VPN" on a paid plan
```

A home or a phone moves between IPv6 addresses inside one block, so on a plan with the details of its proxies, `visitor.resproxy&.dig('match')` and `visitor.mobproxy&.dig('match')` say how the address matched. `address` means this one. `block` means another address of the same home or phone, in the last 7 days, which is a reason to ask for more rather than to refuse.

`visitor.raw` is the whole answer as one hash. Save it with the review in a JSON column, because by the time the restaurant complains the address may belong to somebody else.

## One client, and no lookup before a fork

The cache is in the client, so make one and keep it in a constant, as the job does. Threads can share it. When 25 of them asked about the same address at once, one request went out and all 25 had its answer.

A fork is another matter. Puma with several workers loads your app once and then copies the process, and libcurl can't be used on both sides of that. **One lookup while the app boots, and every lookup in the workers raises a `VPNDetection::Error` of kind `:network`**, which trying again won't help. Building the client at boot is fine. So send nothing before the fork or, on Linux, call `Ethon::Curl.allow_handles_after_fork!` in each worker's boot hook, before its first request.

## Raise it, or write it down

Where another try could help, the client has already tried twice more before it raises. What you do then depends on `e.kind`:

| `e.kind` | What happened | In a job |
| --- | --- | --- |
| `:network`, `:server_error` | no connection, a timeout, or a fault of ours | raise it, and a later run will do |
| `:rate_limited` | too many requests at once | raise it; `e.retry_after_seconds` is the wait we ask for |
| `:quota_exceeded` | the quota of your organization is used up, or a paid plan reached its overage cap | [run it again after the reset](#run-it-again-when-the-quota-resets) |
| `:unauthorized`, `:forbidden` | a wrong or revoked key, or one that may not do this or not from this server | tell a person, since every review goes up unchecked |
| `:bad_request` | not an IP address (`79.127.145.69:443` has a port on the end), or a batch on a free key | fix the code that sent it |

The first two rows are where `e.retryable?` is true. You also have `e.status`, from HTTP, and `e.message`, in our words. If an answer ever came marked `cap_reached`, it would be a `:quota_exceeded` as well, with the answer in `e.result`. Set `retries: -1` or another option that can't work, and you get an `ArgumentError` on that line.

## Go back over the reviews nobody checked

On a paid plan, `lookup_batch` takes a list of any length and sends it 1,000 addresses at a time:

```ruby
addresses = Review.where(outcome: 'record').distinct.pluck(:address)

VPN.lookup_batch(addresses).each do |address, visitor|
  next warn("#{address}: #{visitor.message}") if visitor.is_a?(VPNDetection::Error)

  hidden = !visitor.relay? && (visitor.tor? || visitor.vpn?)
  Review.where(address: address).update_all(outcome: hidden ? 'ask' : 'allow')
end
```

The hash is in your list's order, with each address once and spelled as you had it. **An address that failed has its error for a value**, so check the class before you read a flag. One typo costs you one entry, and if the quota runs out halfway you keep the half that was answered. On a free key, two addresses or more come back as `:bad_request` with status 402, so call `lookup` in a loop there.

## When Googlebot reads every review in a minute

It may be a competitor copying them, since anybody can write Googlebot in a `User-Agent`. Pass the header along with the address, and the answer tells you if Google vouches for the pair:

```ruby
agent = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'

VPN.lookup('66.249.66.1', user_agent: agent).user_agent
# => {"agent" => "Googlebot", "kind" => "bot", "verdict" => "verified"}
```

The same header from the VPN in Dublin is `spoofed`. A crawler whose owner publishes no addresses is `unverifiable`, a browser is `not_bot`, and `user_agent` is `nil` on a plan that doesn't answer it. `lookup_batch` takes `user_agents:`, a hash from address to header. [What to do with each verdict](https://docs.vpndetection.io/guides/verify-crawlers?utm_source=readme&utm_medium=referral&utm_campaign=sdk-ruby) is a guide of its own.

## Options of `Client.new`

| Option | Default | |
| --- | --- | --- |
| `cache_max_size` | 10,000 | addresses kept in memory; `cache: false` keeps none |
| `cache_ttl` | 3,600 | how many seconds an answer is kept |
| `timeout` | 30 | seconds for each try; `0` waits for as long as it takes |
| `retries` | 2 | more tries, after the wait we ask for, or a quarter of a second and then twice that |
| `concurrency` | 8 | parts of a batch on their way at once |

`timeout:` and `retries:` also fit on a single call, and `concurrency:` on a batch. While a person waits for a page, use something like `VPN.lookup(address, timeout: 2, retries: 0)`. In Rails, [the middleware](https://docs.vpndetection.io/sdks/rails?utm_source=readme&utm_medium=referral&utm_campaign=sdk-ruby) has the answer ready before your controller runs.

Private and reserved addresses, `10.0.0.1` for one, never leave your server. They answer `true` to `bogon?`, and use no quota. `VPNDetection.bogon?(address)` asks without a client. Requests go through `HTTPS_PROXY` if you set it.

## Run it again when the quota resets

```ruby
mine = VPN.my_entitlement
mine.plan.name         # "Free"
mine.usage.requests    # what has been used
mine.usage.hard_limit  # where answers stop, or nil if they don't
mine.usage.window_end  # when the count starts over, as a Time
```

The job above lets a review up unchecked once the quota is used. If yours should wait for the reset, change the first line of the `rescue` in `decide` to `raise if e.retryable? || e.kind == :quota_exceeded`, and `perform` to this:

```ruby
def perform(review_id, address)
  Review.find(review_id).update!(outcome: decide(address))
rescue VPNDetection::Error => e
  raise unless e.kind == :quota_exceeded

  reset = VPN.my_entitlement.usage.window_end
  self.class.perform_at(reset + rand(3600), review_id, address)
end
```

The `rand` keeps a thousand jobs from waking in the same second. To tell plans apart in code use `plan.key`, as `plan.name` may change. The count is a few seconds behind. For the address that your own server calls from there is `VPN.my_ip`, which counts as a lookup and is never cached.

## Ask a file about Tor

For millions of addresses, or on a server that can't reach us, use a database file. Any key with the **Download databases** permission can fetch Tor IP, which is open to every organization. This suits a nightly rake task:

```ruby
require 'digest'

path = 'tor_ip_v1.mmdb'
newest = VPN.database.checksums('tor_ip_v1', 'mmdb').sha256
have = Digest::SHA256.file(path).hexdigest if File.exist?(path)
VPN.database.download('tor_ip_v1', 'mmdb', path) unless have == newest
```

The `maxmind-db` gem reads it: `MaxMind::DB.new(path).get(address)` is `nil` for an address that isn't Tor's. A download is written beside your file and takes its place when it is complete. Open the file again after that, or you go on reading yesterday's.

`database.list` has every database we publish, with the IDs under `versions`. `metadata` lists the columns, and `downloads` who fetched what. `download_url` gives you a link that soon stops working, and `download_bytes` puts the whole file in memory. All three downloads take `build:`, for the build that a webhook names, which we keep for 7 days. The calls that don't carry a file take a `timeout:`. More is under [fetching files by API](https://docs.vpndetection.io/integrations/database-api?utm_source=readme&utm_medium=referral&utm_campaign=sdk-ruby). For a database without a license, [request an evaluation](https://vpndetection.io/contact?purpose=evaluation&subject=Evaluation+license&utm_source=readme&utm_medium=referral&utm_campaign=sdk-ruby).

## Stub it in your tests

[WebMock](https://github.com/bblimke/webmock) knows the HTTP library this gem uses. A stubbed answer needs its `ip` and the flags your code reads:

```ruby
stub_request(:get, 'https://api.vpndetection.io/79.127.145.69')
  .to_return(body: '{"ip": "79.127.145.69", "is_vpn": true}')
```

If you add `location` or `asn`, copy it whole from a real answer, because the client refuses one with a piece missing. With `.to_return(status: 429)` you see what your code does once the quota is used. Answers are cached from one test to the next, so build the test client with `cache: false`.

## For apps that sign people in

Suppose that you write a tool for restaurants, and some of them have VPNDetection accounts. They can approve your tool in the browser and choose which of their API keys it uses, without copying it anywhere. You don't get to see the key. You get a token for our [MCP server](https://docs.vpndetection.io/integrations/mcp?utm_source=readme&utm_medium=referral&utm_campaign=sdk-ruby), where lookups count on their quota; `VPN.lookup` works with keys alone. [Keys and sign-in](https://docs.vpndetection.io/api/auth?utm_source=readme&utm_medium=referral&utm_campaign=sdk-ruby#oauth-tokens) describes the scopes. None of these calls needs a key of yours, so the client below has none.

### Sign in with OAuth (device flow)

A program in a terminal can't take a redirect, so it shows a code to type in elsewhere:

```ruby
signin = VPNDetection::Client.new
device = signin.oauth.device_authorization('your-client-id', scope: 'account.read apikeys.read apikeys.reveal')
puts "Open #{device.verification_uri} and enter #{device.user_code}"

token = signin.oauth.poll_device_token('your-client-id', device)
abort 'No API key was picked' if token.apikey.nil?
client = VPNDetection::Client.new(api_key: token.apikey)
```

This one is kept for clients that we registered ourselves, such as our CLI, and only they are given the key. The poll waits until the person has decided: `VPNDetection::OauthAccessDeniedError` is a no, and `VPNDetection::OauthExpiredTokenError` means that the code ran out. `signin.oauth.revoke('your-client-id', token.refresh_token)` signs the machine out.

### Sign in with OAuth (authorization code)

An app of your own takes this one. The browser goes to `url` and returns to your callback, so the PKCE pair and the `state` have to wait in the session:

```ruby
signin = VPNDetection::Client.new
redirect_uri = 'http://127.0.0.1:8765/callback'
pkce = signin.oauth.create_pkce
url = signin.oauth.authorization_url('your-client-id', redirect_uri, pkce.challenge,
                                     scope: 'apikeys.use', state: 'your-state')

# In the callback, once params[:state] is the one you sent:
token = signin.oauth.exchange_authorization_code('your-client-id', params[:code], pkce.verifier, redirect_uri)
```

A code can be exchanged once. You store `token.access_token` and `token.refresh_token`, and `token.apikey` is always `nil` here. When the access token is about to expire, `oauth.exchange_refresh_token('your-client-id', token.refresh_token)` returns a new pair and ends the old one. If your app serves a client metadata document, the document's https URL is its client ID.

### Register a client

Without such a document, let the app register itself:

```ruby
registration = signin.oauth.register(['http://127.0.0.1:8765/callback'], client_name: 'Your App')
registration.client_id # use it in place of 'your-client-id'
```

The address has to be https with a public host name, or http on the person's own machine, whatever the port. Nothing is stored before somebody approves the app, so registering a second time does no harm.

## Other Libraries

There are official VPNDetection client libraries available for many languages including PHP, Python, Go, Java, Ruby, and many popular frameworks such as Django, Rails, and Laravel. See our GitHub at https://github.com/vpndetection-io for more.

## About VPNDetection

VPN Detection API: Accurate anonymity detection identifying VPNs, residential proxies, hosting servers, Tor nodes, CDNs, relays and more.

[<picture><source media="(prefers-color-scheme: dark)" srcset="https://s3.vpndetection.io/vpndetection-public/brand/logo-dark.svg"><img src="https://s3.vpndetection.io/vpndetection-public/brand/logo.svg" alt="VPNDetection" height="40"/></picture>](https://vpndetection.io/?utm_source=readme&utm_medium=referral&utm_campaign=sdk-ruby)

## License

This project is licensed under the [MIT License](LICENSE).
