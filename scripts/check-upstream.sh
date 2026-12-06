#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

ROOT="$(repo::root)"

MLKEM=https://github.com/pq-code-package/mlkem-native.git
MLDSA=https://github.com/pq-code-package/mldsa-native.git
SLHDSA=https://github.com/pq-code-package/slhdsa-c.git
MONOCYPHER=https://github.com/LoupVaillant/Monocypher.git

DRIFT=0

pin() {
    sed -n 's/^PIN=//p' "$ROOT/scripts/vendor-$1.sh"
}

tip() {
    git ls-remote "$1" HEAD | cut -f1
}

release() {
    local url="$1" pattern="${2:-^[0-9]+\.[0-9]+\.[0-9]+$}" refs tag sha
    refs="$(git ls-remote --tags "$url")"
    # sort -V ranks "~" below the end of a string, so a pre-release sorts before its release.
    tag="$(printf '%s\n' "$refs" | sed -n 's|.*refs/tags/||p' | sed 's|\^{}$||' \
        | sort -u | grep -E "$pattern" | sed 's|-|~|' | sort -V | tail -1 | sed 's|~|-|')"
    sha="$(printf '%s\n' "$refs" \
        | awk -v ref="refs/tags/$tag^{}" '$2 == ref { print $1 }')"
    if [ -z "$sha" ]; then
        sha="$(printf '%s\n' "$refs" \
            | awk -v ref="refs/tags/$tag" '$2 == ref { print $1 }')"
    fi
    printf '%s\t%s' "$sha" "$tag"
}

# "-" fills the columns of an upstream that the script cannot list or that has no release.
row() {
    local name=$1 pinned=$2 upstream=${3:--} note=${4:--}
    local verdict=ok
    if [ "$pinned" != "$upstream" ]; then
        verdict=DRIFT
        DRIFT=1
    fi
    printf '%-14s %-40s %-40s %-12s %s\n' \
        "$name" "$pinned" "$upstream" "$note" "$verdict"
}

printf '%-14s %-40s %-40s %-12s %s\n' dependency pinned upstream note status

MLKEM_LATEST="$(release "$MLKEM" '^v[0-9]+\.[0-9]+\.[0-9]+$')"
row mlkem-native "$(pin mlkem-native)" "$(cut -f1 <<<"$MLKEM_LATEST")" \
    "$(cut -f2 <<<"$MLKEM_LATEST")"

MLDSA_LATEST="$(release "$MLDSA" '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$')"
row mldsa-native "$(pin mldsa-native)" "$(cut -f1 <<<"$MLDSA_LATEST")" \
    "$(cut -f2 <<<"$MLDSA_LATEST")"

row slhdsa "$(pin slhdsa)" "$(tip "$SLHDSA")" HEAD

MONOCYPHER_LATEST="$(release "$MONOCYPHER")"
row monocypher "$(pin monocypher)" "$(cut -f1 <<<"$MONOCYPHER_LATEST")" \
    "$(cut -f2 <<<"$MONOCYPHER_LATEST")"

exit "$DRIFT"
