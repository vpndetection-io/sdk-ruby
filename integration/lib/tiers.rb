# frozen_string_literal: true

# Which plan tiers this run can observe, and the secret each one needs.
#
# A tier is observable only when its secret holds something non-empty. Actions
# interpolates a secret that does not exist to an EMPTY STRING rather than
# leaving the variable unset, and a client built with an empty key sends no
# authorization header at all, so an empty key runs as a second unauthenticated
# client and every comparison against it is vacuously true.

module Tiers
  # Ascending, one rung per plan tier. `widens` is what the rung promises against
  # whichever observable rung sits below it: the first paid tier serves strictly
  # more than no key; every paid plan answers the same fields, so a higher paid
  # tier only keeps what the one under it serves. The free rung's key is on the
  # free plan: its answer has every field while its organization's lookups of the
  # UTC day answer them, and the basics after, without `is_vpn`, so it promises
  # nothing and is never the rung a later one is compared against.
  #
  # Field COUNTS are deliberately absent. Pinning "starter answers seven fields"
  # turns a pricing change into a red SDK build; the relation between the tiers
  # is what the client actually has to keep.
  RUNGS = [
    { tier: 'unauth', secret: nil, widens: false },
    { tier: 'free', secret: 'VPNDETECTION_STAGING_KEY_FREE', widens: false },
    { tier: 'starter', secret: 'VPNDETECTION_STAGING_KEY_STARTER', widens: true },
    { tier: 'scale', secret: 'VPNDETECTION_STAGING_KEY_SCALE', widens: false },
    { tier: 'max', secret: 'VPNDETECTION_STAGING_KEY_MAX', widens: false },
  ].freeze

  module_function

  def unauth
    RUNGS.first
  end

  # A key on the free plan, with its organization's full answers for the day.
  def free
    RUNGS[1]
  end

  # The cheapest rung a batch can run on: POST /batch needs a paid plan.
  def paid
    RUNGS[2]
  end

  def max
    RUNGS.last
  end

  def key(rung)
    return nil if rung[:secret].nil?

    value = ENV.fetch(rung[:secret], '').strip
    value.empty? ? nil : value
  end

  # A reason, or nil when this tier can be exercised.
  def skip_for(rung)
    return nil if rung[:secret].nil? || key(rung)

    "#{rung[:secret]} is not set, so the #{rung[:tier]} tier cannot be exercised"
  end

  def observable
    RUNGS.select { |rung| skip_for(rung).nil? }
  end

  # The ladder needs two rungs to say anything. The unauthenticated one is always
  # there, so this only fires when no tier secret at all is configured.
  def ladder_skip
    return nil if observable.length > 1

    'no tier secret is set, so there is no ladder to compare'
  end

  # Surfaced on the workflow run itself, so a skip is visible without opening the
  # log and reading to the end of it.
  def notice(message)
    return puts("==> #{message}") unless ENV['GITHUB_ACTIONS'] == 'true'

    puts "::notice title=Integration::#{message}"
  end
end
