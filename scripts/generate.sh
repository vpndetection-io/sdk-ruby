#!/bin/bash

# Regenerates the wire layer from the PINNED spec in spec/openapi.yaml.
#
# The generator runs in its official container, so nothing has to be installed
# locally, and it reads the committed spec rather than a URL, so the build is
# reproducible and offline. Refresh the spec with scripts/download-spec.sh, run
# this, and commit both together so a reviewer sees which spec produced which
# client.
#
# The output is COMMITTED. A gem installs from source with no build step, so a
# gitignored client would ship a package that cannot require itself.

set -euo pipefail

cd "$(dirname "$0")/.."

GENERATOR_IMAGE="${GENERATOR_IMAGE:-openapitools/openapi-generator-cli:v7.25.0}"

PROPS="gemName=vpndetection,moduleName=VPNDetection,hideGenerationTimestamp=true"

# The spec's `Error` schema is the database API's `{rc}` envelope. Left alone it
# generates VPNDetection::Error, which is the name Ruby convention reserves for a
# gem's own exception base class, so the two would be the same constant.
MODELS="Error=ErrorEnvelope"

# The generated wire classes are named from the TAG, so the Database tag would
# take `DatabaseApi` - which is the name the hand-written accessor wants, since
# `client.database` is a DatabaseApi in every brand. internetdata only avoids
# the clash because its tag happens to be "Database v2". Suffix the generated
# ones instead of relying on a tag staying inconvenient; they ARE the wire
# layer, so the name is honest. `Database` itself is the family MODEL now.

# The response wrappers are inline in the spec, so the generator names them after
# the operation and status code (DatabaseChecksum200Response). --model-name-mappings
# does NOT reach an inline schema; only --inline-schema-name-mappings does, keyed by
# the generator's own placeholder name.
#
# The digests are NOT here any more: they became a named `DbChecksums` schema, so
# the generator emits that name on its own.
NAMES="listDatabases_200_response=DatabaseList"
NAMES="${NAMES},listDownloads_200_response=DownloadList"
NAMES="${NAMES},databaseChecksum_200_response=DatabaseChecksumsResponse"

# The two `mslm:` members of TokenResponse would otherwise surface as
# `mslm_apikey_id` and `mslm_apikey`.
PROPERTIES="mslm:apikey_id=apikey_id,mslm:apikey=apikey"

# Requiring the gem loads every wire class. Keep the methods and models
# already shipped without exposing the other account operations. OAuth
# builds its own requests but still returns the generated models.
OPERATIONS='lookupIp|lookupMyIp|lookupBatch|myEntitlement'
OPERATIONS+='|listDatabases|downloadDatabase|databaseMetadata|databaseChecksum|listDownloads'
OPERATIONS+='|accountIdentity|accountOrg|accountOrgMembers|accountListApikeys|accountCreateApikey'
OPERATIONS+='|accountRotateApikey|accountRevokeApikey|accountRevealApikey'

SELECT="apis,models=LookupResponse:BatchLookupRequest:BatchLookupResponse:BatchLookupError:VpnDetail"
SELECT+=":ClassDetail:ProxyDetail:IspproxyDetail:PubproxyDetail:Location:Asn:UserAgentVerdict:BotDetail"
SELECT+=":CarrierDetail:SatelliteDetail:SshDetail:SmtpDetail:WebDetail:DnsResolverDetail:BitTorrentDetail"
SELECT+=":Company:AbuseContact:LookupError:Error:Standing:DatabaseFormat:DatabaseFormatSize:Database"
SELECT+=":DatabaseVersion:Download:DbChecksums:DatabaseMetadataColumn:DatabaseMetadata:DatabaseList"
SELECT+=":DownloadList:DatabaseChecksumsResponse:Entitlement:EntitlementApikey:EntitlementPlan"
SELECT+=":EntitlementUsage:EntitlementError:AccountRc:Identity:AccountCredential:AccountUser:AccountOrgRef"
SELECT+=":AccountOrgWrap:AccountOrg:AccountOrgMembers:AccountOrgMember:ApikeyList:ApikeyDetail"
SELECT+=":AccountCreateApikeyRequest:AccountCreatedApikey:AccountRevealedApikey:OauthMetadata"
SELECT+=":DeviceAuthorization:TokenResponse:ClientRegistration:ClientRegistrationRequest:OauthError"
SELECT+=",supportingFiles,apiTests=false,modelTests=false,apiDocs=false,modelDocs=false"

rm -rf .gen
mkdir -p .gen

docker run --rm \
    -v "$PWD/spec:/spec:ro" \
    -v "$PWD/.gen:/out" \
    "$GENERATOR_IMAGE" generate \
    -i /spec/openapi.yaml \
    -g ruby --library typhoeus \
    -o /out \
    --model-name-mappings "$MODELS" \
    --api-name-suffix WireApi \
    --inline-schema-name-mappings "$NAMES" \
    --name-mappings "$PROPERTIES" \
    --openapi-normalizer "FILTER=operationId:$OPERATIONS" \
    --global-property "$SELECT" \
    --additional-properties="$PROPS" \
    >/dev/null

# Only the wire layer is taken. The generator also emits lib/vpndetection.rb and
# lib/vpndetection/version.rb, which are OURS, plus a gemspec, Gemfile, Rakefile,
# README, rubocop config, travis and gitlab CI files and an rspec suite - all of
# which would overwrite the repo if the output were unpacked over it.
# The generator writes `defined?(Rails) ? Rails.logger : ...` into
# configuration.rb, and that file lives inside `module VPNDetection` - so the
# bare constant resolves to VPNDetection::Rails first, which EXISTS as soon as
# the vpndetection-rails gem is loaded. And a ::Rails without a logger is no
# Rails app: railties' minitest plugin defines a bare one in any bundle holding
# railties, so building a client raised NoMethodError. Re-applied here rather
# than by hand, because a hand-fix to a generated file survives exactly until
# the next regeneration; it was lost that way once already.
function patch_rails_constant() {
    local configuration=".gen/lib/vpndetection/configuration.rb"
    sed -i 's|defined?(Rails) ? Rails.logger|defined?(::Rails) \&\& ::Rails.respond_to?(:logger) ? ::Rails.logger|' \
        "$configuration"
    if ! grep -q 'defined?(::Rails) && ::Rails.respond_to?(:logger) ? ::Rails.logger' "$configuration" ; then
        echo "could not patch the Rails logger in ${configuration}: its line changed shape" >&2
        exit 1
    fi
}

# A value the API adds to a closed vocabulary in an ANSWER (a tier, a standing,
# a license type, a format, an outcome) comes back as served. The generated
# readers refuse one: a named enum's build_from_hash raises, and an inline
# enum's setter fails, so the whole answer was a server_error, in every installed
# release, the day the API added a value. Transport.check_type! still refuses a
# wrong TYPE, and DatabaseApi#check_format! still refuses an unpublished format
# in a request before the network.
function open_response_enums() {
    local models=.gen/lib/vpndetection/models
    perl -0pi \
        -e 's/^      return value if (\w+)\.all_vars\.include\?\(value\)\n      raise "Invalid ENUM value #\{value\} for class #\1"\n/      value\n/mg;' \
        -e 's/^      validator = EnumAttributeValidator\.new\([^\n]*\n      unless validator\.valid\?\(\w+\)\n        fail ArgumentError, "invalid value for [^\n]*\n      end\n//mg' \
        "$models"/*.rb
    if grep -q -e 'Invalid ENUM value' -e '^      validator = EnumAttributeValidator' "$models"/*.rb ; then
        echo "could not open the response enums: a generated reader changed shape" >&2
        exit 1
    fi
}

# Plain Ruby serializes a Time in a hash with Time#to_s. The API needs
# RFC 3339, including the offset, when the caller sets a key's expiry.
function format_key_expiry() {
    local client=.gen/lib/vpndetection/api_client.rb
    if [ "$(grep -c '^      local_body\.to_json$' "$client")" != 1 ] ; then
        echo "could not format key expiry: the generated request body changed shape" >&2
        exit 1
    fi
    sed -i '/^      local_body\.to_json$/i\
      if model.is_a?(AccountCreateApikeyRequest) && local_body[:expires].is_a?(Time)\
        expires = local_body[:expires]\
        local_body[:expires] = expires.iso8601(expires.nsec.zero? ? 0 : 9)\
      end' "$client"
}

patch_rails_constant
open_response_enums
format_key_expiry
# The generator turns a final newline in a description into a trailing space.
sed -i '/^[[:blank:]]*#/s/[[:blank:]]*$//' .gen/lib/vpndetection/api/*.rb
rm -rf lib/vpndetection/{api,models} lib/vpndetection/{api_client,api_error,api_model_base,configuration}.rb
cp -R .gen/lib/vpndetection/api lib/vpndetection/api
cp -R .gen/lib/vpndetection/models lib/vpndetection/models
for f in api_client api_error api_model_base configuration ; do
    cp ".gen/lib/vpndetection/${f}.rb" "lib/vpndetection/${f}.rb"
done

rm -rf .gen
echo "regenerated the wire layer under lib/vpndetection from spec/openapi.yaml"
grep -m1 '^  version:' spec/openapi.yaml
