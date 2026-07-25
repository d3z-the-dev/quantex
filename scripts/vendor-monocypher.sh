#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

PIN=ab2b16dd619ad5f6979a4fbe69cfa324a6fcc35f
UPSTREAM=https://github.com/LoupVaillant/Monocypher.git

DESTINATION="$(repo::root)/quantex/cbits/monocypher"

vendor::checkout "$UPSTREAM" "$PIN" CHECKOUT

rm -rf "$DESTINATION"
mkdir -p "$DESTINATION"
cp "$CHECKOUT"/src/monocypher.{c,h} "$CHECKOUT/LICENCE.md" "$DESTINATION"
