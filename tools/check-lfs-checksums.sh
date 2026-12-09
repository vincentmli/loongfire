#!/bin/bash
# tools/check-lfs-checksums.sh
# Verify (and optionally fix) $(DL_FILE)_BLAKE2 checksums in lfs/* against cache/*
#
# Usage:
#   ./tools/check-lfs-checksums.sh          # report only
#   ./tools/check-lfs-checksums.sh --fix    # rewrite mismatched checksums
#   ./tools/check-lfs-checksums.sh -d       # debug output

set -u

# Resolve repo root from script location (tools/ -> ..)
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1

FIX=0; DEBUG=0
for arg in "$@"; do
    case "$arg" in
        --fix) FIX=1 ;;
        -d|--debug) DEBUG=1 ;;
    esac
done

dbg() { [ "$DEBUG" -eq 1 ] && echo "DBG: $*" >&2; }

shopt -s nullglob
mismatch=0; missing=0; ok=0; skip=0

for lfs in lfs/*; do
    [ -f "$lfs" ] || continue
    grep -q '_BLAKE2' "$lfs" || continue

    # --- declared checksum ---
    declared=$(grep -m1 '_BLAKE2[[:space:]]*=' "$lfs" \
               | sed 's/.*=[[:space:]]*//' | tr -d '[:space:]')
    if [ -z "$declared" ]; then
        skip=$((skip+1)); continue
    fi

    # --- raw vars ---
    VER=$(grep -m1 -E '^VER[[:space:]]*=' "$lfs" \
          | sed -E 's/^VER[[:space:]]*=[[:space:]]*//' | tr -d '[:space:]"')
    THISAPP=$(grep -m1 -E '^THISAPP[[:space:]]*=' "$lfs" \
              | sed -E 's/^THISAPP[[:space:]]*=[[:space:]]*//' | tr -d '[:space:]"')
    DL_FILE=$(grep -m1 -E '^DL_FILE[[:space:]]*=' "$lfs" \
              | sed -E 's/^DL_FILE[[:space:]]*=[[:space:]]*//' | tr -d '[:space:]"')

    dbg "$lfs  VER='$VER' THISAPP='$THISAPP' DL_FILE='$DL_FILE'"

    # --- expand $(VER) inside THISAPP first ---
    THISAPP="${THISAPP//\$(VER)/$VER}"

    # --- expand $(THISAPP) and $(VER) inside DL_FILE ---
    DL_FILE="${DL_FILE//\$(THISAPP)/$THISAPP}"
    DL_FILE="${DL_FILE//\$(VER)/$VER}"

    dbg "  -> resolved DL_FILE='$DL_FILE'"

    if [ -z "$DL_FILE" ]; then
        echo "SKIP  $lfs (no DL_FILE)"; skip=$((skip+1)); continue
    fi

    cache_file="cache/$DL_FILE"
    dbg "  -> cache_file='$cache_file'"

    if [ ! -f "$cache_file" ]; then
        echo "MISS  $lfs -> $cache_file not in cache"
        missing=$((missing+1)); continue
    fi

    actual=$(b2sum "$cache_file" | awk '{print $1}')

    if [ "$actual" = "$declared" ]; then
        dbg "  -> OK"
        ok=$((ok+1))
    else
        echo "DIFF  $lfs"
        echo "        file:     $cache_file"
        echo "        declared: $declared"
        echo "        actual:   $actual"
        mismatch=$((mismatch+1))

        if [ "$FIX" -eq 1 ]; then
            sed -i -E "s|^([[:space:]]*\\\$\(DL_FILE\)_BLAKE2[[:space:]]*=[[:space:]]*).*|\1${actual}|" "$lfs"
            echo "        -> updated $lfs"
        fi
    fi
done

echo
echo "Summary: ok=$ok mismatch=$mismatch missing=$missing skip=$skip"
[ "$FIX" -eq 1 ] && echo "(mismatches were rewritten)"
