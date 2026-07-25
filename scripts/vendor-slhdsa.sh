#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

PIN=d25ccc6a2c6512dd44cfaf81e44181a3010757b1
UPSTREAM=https://github.com/pq-code-package/slhdsa-c.git

DESTINATION="$(repo::root)/quantex/cbits/slhdsa-c"

FILES=(
    LICENSE
    cbmc.h plat_local.h slh_sys.h
    sha2_256.c sha2_512.c sha2_api.h
    sha3_api.c sha3_api.h sha3_f1600.c
    slh_adrs.h slh_var.h slh_param.h
    slh_dsa.c slh_dsa.h
    slh_sha2.c slh_shake.c
)

vendor::checkout "$UPSTREAM" "$PIN" CHECKOUT

rm -rf "$DESTINATION"
mkdir -p "$DESTINATION"
for file in "${FILES[@]}"; do
    cp "$CHECKOUT/$file" "$DESTINATION/$file"
done
