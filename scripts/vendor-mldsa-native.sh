#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

PIN=c9999d77599a9f0f0281ad745ad59a83f177b22c
UPSTREAM=https://github.com/pq-code-package/mldsa-native.git

DESTINATION="$(repo::root)/quantex/cbits/mldsa-native"
EXAMPLE=examples/monolithic_build_multilevel

vendor::checkout "$UPSTREAM" "$PIN" CHECKOUT

rm -rf "$DESTINATION"
mkdir -p "$DESTINATION"
cp -L "$CHECKOUT/$EXAMPLE"/mldsa_native_all.{c,h} "$DESTINATION"
cp -RL "$CHECKOUT/$EXAMPLE/mldsa_native" "$DESTINATION"
cp "$CHECKOUT/LICENSE" "$DESTINATION"

rm -rf "$DESTINATION"/mldsa_native/src{,/fips202}/native
rm -f "$DESTINATION/mldsa_native/mldsa_native_asm.S"

sed -i 's|^/\* #define MLD_CONFIG_NO_RANDOMIZED_API \*/$|#define MLD_CONFIG_NO_RANDOMIZED_API|' \
    "$DESTINATION/mldsa_native/mldsa_native_config.h"
grep -q '^#define MLD_CONFIG_NO_RANDOMIZED_API$' \
    "$DESTINATION/mldsa_native/mldsa_native_config.h" \
    || die "failed to enable MLD_CONFIG_NO_RANDOMIZED_API"
