#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

cd "$(repo::root)"

cabal build quantex-examples

mapfile -t EXAMPLES < <(awk '/^executable/ {print $2}' examples/quantex-examples.cabal)

for example in "${EXAMPLES[@]}"; do
    echo "== $example =="
    "$(cabal list-bin "$example")"
    echo
done
