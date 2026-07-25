#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

PIN=15c0f3deeefbfa8cb6cd32a99e1ca3b738c66bf0
UPSTREAM=https://github.com/usnistgov/ACVP-Server.git

DESTINATION="${1:-$(repo::root)/../kat-cache}"

VECTORS=(
    ML-KEM-keyGen-FIPS203
    ML-KEM-encapDecap-FIPS203
    ML-DSA-keyGen-FIPS204
    ML-DSA-sigGen-FIPS204
    ML-DSA-sigVer-FIPS204
    SLH-DSA-keyGen-FIPS205
    SLH-DSA-sigGen-FIPS205
    SLH-DSA-sigVer-FIPS205
)

complete() {
    [ -f "$DESTINATION/acvp/COMMIT" ] || return 1
    [ "$(cat "$DESTINATION/acvp/COMMIT")" = "$PIN" ] || return 1
    for vector in "${VECTORS[@]}"; do
        [ -d "$DESTINATION/acvp/$vector" ] || return 1
    done
}

if complete; then
    exit 0
fi

paths=()
for vector in "${VECTORS[@]}"; do
    paths+=("gen-val/json-files/$vector")
done

vendor::sparse "$UPSTREAM" "$PIN" CHECKOUT "${paths[@]}"

mkdir -p "$DESTINATION/acvp"
for vector in "${VECTORS[@]}"; do
    rm -rf "$DESTINATION/acvp/$vector"
    cp -a "$CHECKOUT/gen-val/json-files/$vector" "$DESTINATION/acvp/$vector"
done
echo "$PIN" > "$DESTINATION/acvp/COMMIT"
