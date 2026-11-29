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

# `vpn.method` is never returned, and the pinned spec only declares it so a client typed against it keeps
# compiling, which this client no longer needs to. The pin stays byte-equal to the published spec, so the
# member comes out of a COPY the generator reads, and the edit fails once it matches nothing.
function spec_without_vpn_method() {
    mkdir -p .gen-spec
    perl -0pe '$n += s/^        method:\n          type: string\n          deprecated: true\n(?:          .*\n)*//mg;
               END { die "vpn.method is not in the spec as it was\n" unless $n == 1 }' \
        spec/openapi.yaml > .gen-spec/openapi.yaml
}

rm -rf .gen .gen-spec
mkdir -p .gen
spec_without_vpn_method

docker run --rm \
    -v "$PWD/.gen-spec:/spec:ro" \
    -v "$PWD/.gen:/out" \
    "$GENERATOR_IMAGE" generate \
    -i /spec/openapi.yaml \
    -g ruby --library typhoeus \
    -o /out \
    --model-name-mappings "$MODELS" \
    --api-name-suffix WireApi \
    --inline-schema-name-mappings "$NAMES" \
    --name-mappings "$PROPERTIES" \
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

# The generated Authorization class is not shipped: nothing calls it, client.oauth is the surface,
# and it was public by accident. The OAuth models its accessor returns stay.
function drop_authorization_api() {
    local api=".gen/lib/vpndetection/api/authorization_wire_api.rb"
    if [ ! -f "$api" ] ; then
        echo "could not drop ${api}: the generator no longer emits it there" >&2
        exit 1
    fi
    rm "$api"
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

patch_rails_constant
drop_authorization_api
open_response_enums
rm -rf lib/vpndetection/{api,models} lib/vpndetection/{api_client,api_error,api_model_base,configuration}.rb
cp -R .gen/lib/vpndetection/api lib/vpndetection/api
cp -R .gen/lib/vpndetection/models lib/vpndetection/models
for f in api_client api_error api_model_base configuration ; do
    cp ".gen/lib/vpndetection/${f}.rb" "lib/vpndetection/${f}.rb"
done

rm -rf .gen .gen-spec
echo "regenerated the wire layer under lib/vpndetection from spec/openapi.yaml"
grep -m1 '^  version:' spec/openapi.yaml
