#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

PIN=0ba906cb14b1c241476134d7403a811b382ca498
UPSTREAM=https://github.com/pq-code-package/mlkem-native.git

DESTINATION="$(repo::root)/quantex/cbits/mlkem-native"
EXAMPLE=examples/monolithic_build_multilevel

vendor::checkout "$UPSTREAM" "$PIN" CHECKOUT

rm -rf "$DESTINATION"
mkdir -p "$DESTINATION"
cp -L "$CHECKOUT/$EXAMPLE"/mlkem_native_all.{c,h} "$DESTINATION"
cp -rL "$CHECKOUT/$EXAMPLE/mlkem_native" "$DESTINATION"
cp "$CHECKOUT/LICENSE" "$DESTINATION"

rm -rf "$DESTINATION"/mlkem_native/src{,/fips202}/native

sed -i 's|^/\* #define MLK_CONFIG_NO_RANDOMIZED_API \*/$|#define MLK_CONFIG_NO_RANDOMIZED_API|' \
    "$DESTINATION/mlkem_native/mlkem_native_config.h"
grep -q '^#define MLK_CONFIG_NO_RANDOMIZED_API$' \
    "$DESTINATION/mlkem_native/mlkem_native_config.h" \
    || die "failed to enable MLK_CONFIG_NO_RANDOMIZED_API"
