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

# These helpers return through a variable that the caller names. They declare no
# locals before they write it, because a local of the same name would shadow it.
scratch::claim() {
    printf -v "$1" '%s' "$(mktemp -d)"
    [ -d "${!1}" ] || die "cannot create a scratch directory"
    if [ "${#SCRATCH[@]}" -eq 0 ]; then
        trap scratch::cleanup EXIT
    fi
    SCRATCH+=("${!1}")
}

vendor::pin() {
    if [ "$(git -C "$1" rev-parse HEAD)" != "$2" ]; then
        git -C "$1" fetch -q --depth 1 origin "$2"
        git -C "$1" checkout -q "$2"
    fi
}

vendor::checkout() {
    scratch::claim "$3"
    git clone -q --depth 1 "$1" "${!3}"
    vendor::pin "${!3}" "$2"
}

vendor::sparse() {
    scratch::claim "$3"
    git clone -q --filter=blob:none --sparse --depth 1 "$1" "${!3}"
    vendor::pin "${!3}" "$2"
    git -C "${!3}" sparse-checkout set "${@:4}"
}
