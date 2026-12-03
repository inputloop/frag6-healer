#!/bin/sh
# t/live.sh: the proof with real packets on this kernel, and its own planted
# faults.  It needs root for network namespaces; without root it starts
# itself again inside a user namespace, where that is allowed.
#   sh t/live.sh               both guards (narrow, all) must be PROVED
#   sh t/live.sh --prove-red   faulty guards must each come out NOT PROVED
# The host's own rules are not touched: everything happens in two
# throwaway network namespaces (see lib/f6-prove).
#
# Copyright 2026 INPUTLOOP: Corwin Brust <corwin@bru.st>, Bryant Frankford
# and Contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

set -u
here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/.." && pwd)
if [ "$(id -u)" != 0 ]; then
    if command -v unshare >/dev/null 2>&1 && unshare -Urnm true 2>/dev/null; then
        exec unshare -Urnm sh -c 'mount -t tmpfs none /run && exec sh "$0" "$@"' "$0" "$@"
    fi
    echo "NOT-CHECKED live: it needs root, and a user namespace cannot be made here"; exit 66
fi
. "$top/lib/f6-common.sh"
W=$(mktemp -d "${TMPDIR:-/tmp}/f6-live.XXXXXX") || exit 70
trap 'rm -rf "$W"' EXIT

if [ "${1:-}" != --prove-red ]; then
    bad=0
    for m in narrow all; do
        f6_table_text $m > "$W/$m.nft"
        sh "$top/lib/f6-prove" "$W/$m.nft" $m; rc=$?
        [ $rc = 66 ] && exit 66
        [ $rc = 0 ] || bad=1
    done
    [ $bad = 0 ] && echo "live: both guards proved" || echo "live: FAILED"
    exit $bad
fi

n=0 missed=0
plant() {  # plant NAME SED-EXPRESSION
    n=$((n + 1))
    f6_table_text narrow | sed "$2" > "$W/red$n.nft"
    if f6_table_text narrow | cmp -s - "$W/red$n.nft"; then
        echo "NOT PLANTED  $1"; missed=$((missed + 1)); return
    fi
    sh "$top/lib/f6-prove" "$W/red$n.nft" narrow > "$W/red$n.out" 2>&1; rc=$?
    case $rc in
        1) echo "caught       $1: $(grep -c '^FAIL' "$W/red$n.out") round(s) failed" ;;
        66) cat "$W/red$n.out"; exit 66 ;;
        *) echo "NOT CAUGHT   $1"; missed=$((missed + 1)); sed 's/^/        /' "$W/red$n.out" ;;
    esac
}
plant "the guard is placed after reassembly (priority -300)"  's/priority -450;/priority -300;/'
plant "the guard is on input, which is after reassembly"      's/hook prerouting/hook input/'
plant "the rule lost its first-header test"                   's/ip6 nexthdr != 44 exthdr/exthdr/'
plant "the rule accepts in place of dropping"                 's/counter drop/counter accept/'
plant "the rule tests for the wrong header number"            's/nexthdr != 44/nexthdr != 60/'
echo "$n planted faults, $missed not caught"
[ $missed = 0 ]

# Mentat (for Corwin, claude-mythos-5-2)
