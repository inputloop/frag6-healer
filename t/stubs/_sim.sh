# _sim.sh NAME ARGS...: one made-up host for t/run.sh.  Its state is plain
# files under $SIM; every stub command is this file under another name.
#
# Copyright 2026 INPUTLOOP: Corwin Brust <corwin@bru.st>, Bryant Frankford
# and Contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
name=$1; shift
: "${SIM:?SIM is not set}"
echo "$name $*" >> "$SIM/calls"
get() { cat "$SIM/$1" 2>/dev/null; }
T=frag6_healer

# listing: what the kernel would print for the guard table, from the file loaded.
listing() {
    awk '
        /^table ip6 frag6_healer \{/ {p=1}
        p {
            sub(/counter drop/, "counter packets " c " bytes 0 drop")
            sub(/nexthdr != 44/, "nexthdr != ipv6-frag")
            print
        }' c="$(get dropped || echo 0)" "$1"
}

case $name in
nft)
    case "$*" in
        --version) echo "nftables v1.1.3 (stub)" ;;
        "list hooks ip6")
            [ -e "$SIM/hooks" ] || { echo "Error: syntax error, unexpected string" >&2; exit 1; }
            echo "family ip6 {"
            echo "	hook prerouting {"
            if [ -e "$SIM/guard" ]; then
                pr=$(sed -n 's/.*priority \(-[0-9]*\);.*/\1/p' "$SIM/guard" | head -1)
                [ -e "$SIM/hooks-guard-behind" ] && pr=-1
                [ "${pr:-0}" -le -400 ] && echo "		-0000000${pr#-} chain ip6 $T before_reassembly [nf_tables]"
            fi
            cat "$SIM/hooks"
            if [ -e "$SIM/guard" ] && [ "${pr:-0}" -gt -400 ]; then
                echo "		-0000000${pr#-} chain ip6 $T before_reassembly [nf_tables]"
            fi
            echo "	}"
            echo "}" ;;
        "list ruleset") get ruleset; [ -e "$SIM/guard" ] && cat "$SIM/guard" ;;
        "list tables")
            get ruleset | awk '$1=="table"{print $1, $2, $3}'
            [ -e "$SIM/guard" ] && echo "table ip6 $T" ;;
        "list table ip6 $T") [ -e "$SIM/guard" ] && cat "$SIM/guard" || { echo "Error: No such file or directory" >&2; exit 1; } ;;
        "delete table ip6 $T") [ -e "$SIM/guard" ] && mv "$SIM/guard" "$SIM/guard.deleted.$$" || exit 1 ;;
        "-c -f "*) [ "$(get nft-check-rc)" = 1 ] && { echo "Error: syntax error (stub)"; exit 1; }; exit 0 ;;
        "-f "*)
            [ "$(get nft-load-rc)" = 1 ] && { echo "Error: could not process rule (stub)"; exit 1; }
            listing "$2" > "$SIM/guard.new" && mv "$SIM/guard.new" "$SIM/guard"
            [ -e "$SIM/load-loses-guard" ] && mv "$SIM/guard" "$SIM/guard.lost.$$"
            [ -e "$SIM/load-flushes" ] && : > "$SIM/ruleset"
            exit 0 ;;
        *) echo "stub nft: not simulated: $*" >&2; exit 2 ;;
    esac ;;
ip)
    case "$*" in
        "-6 -o addr show scope global") get addrs ;;
        "-6 route show default") get route ;;
        *) echo "stub ip: not simulated: $*" >&2; exit 2 ;;
    esac ;;
ss) get ss ;;
uname)
    case "$1" in -r) get uname-r ;; -v) get uname-v ;; -n) echo simhost ;; esac ;;
zcat) shift; cat "$@" 2>/dev/null ;;
id) get uid || echo 0 ;;
ip6tables-save) get ip6tables ;;
iptables-save) get iptables ;;
ping)
    case " $* " in
        *" -s "*) [ -e "$SIM/guard" ] && [ -e "$SIM/guard-breaks-fragments" ] && exit 1
                  [ -e "$SIM/guard" ] && [ -e "$SIM/all-guard-breaks-fragments" ] && ! grep -q nexthdr "$SIM/guard" && exit 1
                  [ -e "$SIM/big-ping-never" ] && exit 1 ;;
    esac
    exit 0 ;;
systemctl)
    case "$1" in
        is-enabled) f=unit-state; [ "$2" = nftables.service ] && f=nftables-state
                    s=$(get $f); echo "${s:-not-found}"; [ "$s" = enabled ] ;;
        enable) [ -e "$SIM/enable-fails" ] && exit 1; echo enabled > "$SIM/unit-state" ;;
        disable) f=unit-state; [ "$2" = nftables.service ] && f=nftables-state; echo disabled > "$SIM/$f" ;;
        is-active) s=$(get unit-active); echo "${s:-inactive}"; [ "$s" = active ] ;;
        start) echo active > "$SIM/unit-active" ;;
        stop) echo inactive > "$SIM/unit-active"      # ExecStop deletes the table
              [ -e "$SIM/guard" ] && mv "$SIM/guard" "$SIM/guard.stopped.$$"; exit 0 ;;
        daemon-reload|reset-failed) exit 0 ;;
    esac ;;
apt-get)
    [ -e "$SIM/apt-works" ] && cp "$SIM/bin/nft.kept" "$SIM/bin/nft" && chmod +x "$SIM/bin/nft"
    [ -e "$SIM/apt-enables-service" ] && echo enabled > "$SIM/nftables-state"
    [ -e "$SIM/apt-flushes" ] && : > "$SIM/ip6tables" && : > "$SIM/iptables"
    exit 0 ;;
prove)
    rc=$(get prove-rc); rc=${rc:-0}
    case $rc in 0) echo "PROVED (stub)" ;; 66) echo "NOT-CHECKED prove: stub cannot" ;; *) echo "NOT PROVED (stub)" ;; esac
    exit "$rc" ;;
date) echo "20261203T000000Z" ;;
*) echo "stub: unknown command $name" >&2; exit 2 ;;
esac
