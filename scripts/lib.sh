#!/usr/bin/env bash

if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    echo "lib.sh is a library; source it, do not run it." >&2
    exit 1
fi

die() { printf '%s\n' "$*" >&2; exit 1; }

repo::root() {
    cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd
}

SCRATCH=()

scratch::cleanup() {
    [ "${#SCRATCH[@]}" -eq 0 ] || rm -rf "${SCRATCH[@]}"
}

scratch::claim() {
    local dir
    dir="$(mktemp -d)"
    if [ "${#SCRATCH[@]}" -eq 0 ]; then
        trap scratch::cleanup EXIT
    fi
    SCRATCH+=("$dir")
    printf '%s' "$dir"
}

vendor::checkout() {
    local url="$1" pin="$2" outvar="$3" dir
    dir="$(scratch::claim)"
    git clone -q --depth 1 "$url" "$dir"
    if [ "$(git -C "$dir" rev-parse HEAD)" != "$pin" ]; then
        git -C "$dir" fetch -q --depth 1 origin "$pin"
        git -C "$dir" checkout -q "$pin"
    fi
    printf -v "$outvar" '%s' "$dir"
}

vendor::sparse() {
    local url="$1" pin="$2" outvar="$3" dir
    shift 3
    dir="$(scratch::claim)"
    git clone -q --filter=blob:none --sparse --depth 1 "$url" "$dir"
    if [ "$(git -C "$dir" rev-parse HEAD)" != "$pin" ]; then
        git -C "$dir" fetch -q --depth 1 origin "$pin"
        git -C "$dir" checkout -q "$pin"
    fi
    git -C "$dir" sparse-checkout set "$@"
    printf -v "$outvar" '%s' "$dir"
}
