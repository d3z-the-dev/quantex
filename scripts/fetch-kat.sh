#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

PIN=975de31eb83d87039ec88934fdc47d8c312b892d
UPSTREAM=https://github.com/usnistgov/ACVP-Server.git

DESTINATION="${1:-$(repo::root)/../kat-cache}"

VECTORS=(
    ML-KEM-keyGen-FIPS203
    ML-KEM-encapDecap-FIPS203
    ML-KEM-encapDecap-FIPS203-tr1
    ML-DSA-keyGen-FIPS204
    ML-DSA-sigGen-FIPS204
    ML-DSA-sigGen-FIPS204-tr1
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
