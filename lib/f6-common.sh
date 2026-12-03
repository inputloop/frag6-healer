# f6-common.sh: the parts f6-check and f6-heal share (frag6-healer).
# Sourced, never run.  Every outside command is a variable and every path
# sits under F6_ROOT, which is empty on a real host.
#
# Copyright 2026 INPUTLOOP: Corwin Brust <corwin@bru.st>, Bryant Frankford
# and Contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

F6_VERSION=0.1.1
F6_CVE=CVE-2026-139281
# The subject line of the upstream fix; distribution changelogs carry it.
F6_SUBJECT='avoid truncating IPv6 nexthdr offset'
F6_TABLE=frag6_healer
F6_CHAIN=before_reassembly
# The kernel reassembles IPv6 fragments for connection tracking at
# priority -400.  The guard must run before that; -450 is the kernel's own
# "raw, before defrag" slot.
F6_PRIO=-450
F6_DEFRAG_PRIO=-400

: "${F6_ROOT:=}"
: "${F6_ETC:=$F6_ROOT/etc/frag6-healer}"
: "${F6_VAR:=$F6_ROOT/var/lib/frag6-healer}"
: "${F6_UNIT_DIR:=$F6_ROOT/etc/systemd/system}"
F6_UNIT=frag6-healer.service
F6_FILE=$F6_ETC/frag6.nft

: "${NFT:=nft}"
: "${IP:=ip}"
: "${SS:=ss}"
: "${SYSTEMCTL:=systemctl}"
: "${UNAME:=uname}"
: "${ZCAT:=zcat}"
: "${PING:=ping}"
: "${ID:=id}"
: "${IP6TABLES_SAVE:=ip6tables-save}"
: "${IPTABLES_SAVE:=iptables-save}"
: "${SHA256SUM:=sha256sum}"
: "${PYTHON3:=python3}"
: "${APT_GET:=apt-get}"
: "${DATE:=date}"

# The first fixed release of each stable branch (kernel.org; the CVE record
# of 2026-11-30).  A branch not listed here and older than 7.4 has no fixed
# release.  t/crosscheck.pl holds its own copy of this table, typed apart.
F6_FIXED='5.10 275
5.15 226
6.1 193
6.6 163
6.12 119
6.18 65
7.3 6'
F6_FIXED_MAINLINE='7.4'

f6_say() { printf '%s\n' "$*"; }
f6_have() { command -v "$1" >/dev/null 2>&1; }

# line LEVEL NAME SENTENCE: one report line; the level is kept for the exit code.
f6_line() {
    printf '%-11s %-16s %s\n' "$1" "$2" "$3"
    [ -n "${F6_LEVELS:-}" ] && printf '%s\n' "$1" >> "$F6_LEVELS"
    return 0
}

f6_mod() {  # is a kernel module loaded (or built in)?
    grep -q "^$1 " "$F6_ROOT/proc/modules" 2>/dev/null && return 0
    [ -d "$F6_ROOT/sys/module/$1" ]
}

# num_ge A B: is dotted number A >= B (two or three fields)?
f6_num_ge() {
    _a=$1 _b=$2
    while :; do
        _x=${_a%%.*} _y=${_b%%.*}
        [ "${_x:-0}" -gt "${_y:-0}" ] && return 0
        [ "${_x:-0}" -lt "${_y:-0}" ] && return 1
        case $_a in *.*) _a=${_a#*.} ;; *) _a='' ;; esac
        case $_b in *.*) _b=${_b#*.} ;; *) _b='' ;; esac
        [ -z "$_a" ] && [ -z "$_b" ] && return 0
    done
}

# upstream_fixed X.Y.Z: 0 fixed, 1 not fixed.  Only for a true kernel.org
# version number (Debian's, or a plain one); never for a vendor's own count.
f6_upstream_fixed() {
    _v=$1
    _branch=$(printf '%s' "$_v" | cut -d. -f1,2)
    _patch=$(printf '%s' "$_v" | cut -d. -f3)
    f6_num_ge "$_branch" "$F6_FIXED_MAINLINE" && return 0
    _need=$(printf '%s\n' "$F6_FIXED" | awk -v b="$_branch" '$1==b{print $2}')
    [ -n "$_need" ] || return 1
    [ "${_patch:-0}" -ge "$_need" ]
}

# kernel_fix: prints "fixed|not-fixed|unknown<TAB>sentence".
f6_kernel_fix() {
    _r=$($UNAME -r 2>/dev/null)
    _uv=$($UNAME -v 2>/dev/null)
    if [ "${F6_KERNEL_FIXED:-}" = yes ]; then
        printf 'fixed\tthe keeper says the running kernel %s has the fix (F6_KERNEL_FIXED=yes)\n' "$_r"; return
    fi
    _logs=''
    for _f in "$F6_ROOT/usr/share/doc/linux-image-$_r"/changelog* \
              "$F6_ROOT/usr/share/doc/linux-modules-$_r"/changelog*; do
        [ -e "$_f" ] && _logs="$_logs $_f"
    done
    if [ -n "$_logs" ]; then
        # shellcheck disable=SC2086
        if $ZCAT -f $_logs 2>/dev/null | grep -q -e "$F6_SUBJECT" -e "$F6_CVE"; then
            printf 'fixed\tthe changelog of the running kernel %s names the fix\n' "$_r"; return
        fi
    fi
    _up=$(printf '%s\n' "$_uv" | sed -n 's/.*Debian \([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)-.*/\1/p')
    _src='Debian says it is built from'
    if [ -z "$_up" ]; then
        case $_r in
            *[!0-9.]*) ;;
            [0-9]*.[0-9]*.[0-9]*) _up=$_r; _src='it calls itself' ;;
        esac
    fi
    if [ -n "$_up" ]; then
        if f6_upstream_fixed "$_up"; then
            printf 'fixed\tthe running kernel %s: %s %s, which has the fix\n' "$_r" "$_src" "$_up"
        else
            printf 'not-fixed\tthe running kernel %s: %s %s, which is before the fix\n' "$_r" "$_src" "$_up"
        fi
        return
    fi
    printf 'unknown\tthe running kernel %s is a vendor build whose number does not say, and its changelog does not name the fix; taken as not fixed\n' "$_r"
}

# v6_state: prints "off|on<TAB>sentence".
f6_v6_state() {
    _d=$F6_ROOT/proc/sys/net/ipv6/conf/all/disable_ipv6
    if [ ! -e "$_d" ]; then
        printf 'off\tthis kernel runs without IPv6\n'
    elif [ "$(cat "$_d" 2>/dev/null)" = 1 ]; then
        printf 'off\tIPv6 is switched off (disable_ipv6 is 1)\n'
    else
        printf 'on\tIPv6 is on\n'
    fi
}

# reach: prints "internet|private|link<TAB>sentence".  Addresses are counted,
# never printed.
f6_reach() {
    _all=$($IP -6 -o addr show scope global 2>/dev/null | awk '{print $4}')
    _net=$(printf '%s\n' "$_all" | grep -c '^[23]')
    _prv=$(printf '%s\n' "$_all" | grep -ci '^f[cd]')
    if [ "$_net" -gt 0 ]; then
        printf 'internet\t%s routable IPv6 address(es): fragments can arrive from anywhere\n' "$_net"
    elif [ "$_prv" -gt 0 ]; then
        printf 'private\t%s private (fc00::/7) IPv6 address(es) and no routable one: fragments can arrive from the private networks and the link\n' "$_prv"
    else
        printf 'link\tno routable IPv6 address: fragments can arrive only from neighbours on the same link\n'
    fi
}

# hooks_text: the kernel's own list of IPv6 hooks, or nothing when it cannot
# be read (no nft, an old nft, not root).
f6_hooks_text() {
    f6_have "$NFT" || return 1
    _h=$($NFT list hooks ip6 2>/dev/null) || return 1
    printf '%s\n' "$_h"
}

# ct6_rules: how many IPv6 rules track connections (nft ip6/inet, ip6tables).
f6_ct6_rules() {
    _n=0
    if f6_have "$NFT"; then
        _n=$($NFT list ruleset 2>/dev/null | awk '
            $1=="table"{t=($2=="ip6"||$2=="inet")}
            t&&/(^|[ \t])ct |masquerade|dnat|snat|redirect|tproxy/{n++} END{print n+0}')
    fi
    _m=0
    # A legacy listing would load the legacy table; read it only where it is loaded.
    if f6_have "$IP6TABLES_SAVE" && { f6_mod ip6table_filter || f6_mod nf_tables; }; then
        _m=$($IP6TABLES_SAVE 2>/dev/null | grep -cE 'conntrack|--state|MASQUERADE|DNAT|SNAT|REDIRECT|TPROXY|-m socket')
    fi
    echo $(( _n > _m ? _n : _m ))
}

# hook: prints "active|inactive<TAB>read|inferred<TAB>sentence".
f6_hook() {
    if _t=$(f6_hooks_text); then
        if printf '%s\n' "$_t" | grep -q 'ipv6_defrag'; then
            printf 'active\tread\tthe kernel lists its IPv6 reassembly hook (ipv6_defrag) as in use\n'
        else
            printf 'inactive\tread\tthe kernel lists no IPv6 reassembly hook: nothing here tracks IPv6 connections\n'
        fi
        return
    fi
    if ! f6_mod nf_defrag_ipv6; then
        printf 'inactive\tinferred\tthe reassembly module (nf_defrag_ipv6) is not loaded\n'; return
    fi
    _c=$(f6_ct6_rules)
    if [ "$_c" -gt 0 ]; then
        printf 'active\tinferred\tthe hook list cannot be read here, but %s IPv6 rule(s) track connections, which switches reassembly on\n' "$_c"
    else
        printf 'inactive\tinferred\tthe hook list cannot be read here; the module is loaded but no IPv6 rule that tracks connections was found\n'
    fi
}

# table_text MODE: the guard, as an nft file.  MODE is narrow or all.
f6_table_text() {
    case ${1:-narrow} in
        all) _match='exthdr frag exists'
             _why='every IPv6 fragment' ;;
        *)   _match='ip6 nexthdr != 44 exthdr frag exists'
             _why='Fragment header behind another extension header' ;;
    esac
    cat <<EOF
#!/usr/sbin/nft -f
# frag6-healer $F6_VERSION: a guard for $F6_CVE.
# It drops, before the kernel reassembles them (priority $F6_PRIO, ahead of
# $F6_DEFRAG_PRIO), IPv6 fragments that could reach the faulty offset.
# Written by f6-heal; change it there (--revert takes it away).
table ip6 $F6_TABLE
delete table ip6 $F6_TABLE
table ip6 $F6_TABLE {
	chain $F6_CHAIN {
		type filter hook prerouting priority $F6_PRIO; policy accept;
		$_match counter drop comment "frag6-healer: $_why"
	}
}
EOF
}

f6_unit_text() {
    _nftbin=$(command -v "$NFT" 2>/dev/null || echo /usr/sbin/nft)
    [ -n "$F6_ROOT" ] && _nftbin=/usr/sbin/nft
    cat <<EOF
# frag6-healer $F6_VERSION: loads the guard for $F6_CVE at boot, before
# the network comes up.  Written by f6-heal; --revert takes it away.
[Unit]
Description=frag6-healer: drop IPv6 fragments that could reach $F6_CVE
Documentation=https://www.cve.org/CVERecord?id=$F6_CVE
DefaultDependencies=no
Wants=network-pre.target
Before=network-pre.target shutdown.target
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$_nftbin -f ${F6_FILE#"$F6_ROOT"}
ExecStop=$_nftbin delete table ip6 $F6_TABLE

[Install]
WantedBy=sysinit.target
EOF
}

# guard: prints "absent|ok|wrong<TAB>MODE<TAB>DROPPED<TAB>sentence" for the
# table as the kernel holds it now.
f6_guard() {
    if ! f6_have "$NFT"; then
        printf 'absent\t-\t0\tthe nft program is not installed, so the guard cannot be there\n'; return
    fi
    if ! _t=$($NFT list table ip6 "$F6_TABLE" 2>/dev/null); then
        printf 'absent\t-\t0\tthe guard table ip6 %s is not loaded\n' "$F6_TABLE"; return
    fi
    _drop=$(printf '%s\n' "$_t" | sed -n 's/.*counter packets \([0-9][0-9]*\).*/\1/p' | head -1)
    _drop=${_drop:-0}
    if ! printf '%s\n' "$_t" | grep -Eq 'hook prerouting priority (-450|raw - 150);'; then
        printf 'wrong\t-\t%s\tthe guard table is loaded but its chain is not on prerouting at priority %s, so reassembly may run first\n' "$_drop" "$F6_PRIO"; return
    fi
    if printf '%s\n' "$_t" | grep -Eq 'ip6 nexthdr != (44|ipv6-frag) exthdr frag exists counter packets [0-9]+ bytes [0-9]+ drop'; then
        printf 'ok\tnarrow\t%s\tthe guard is loaded ahead of reassembly (fragments whose Fragment header is not first are dropped)\n' "$_drop"
    elif printf '%s\n' "$_t" | grep -Eq '^[[:space:]]*exthdr frag exists counter packets [0-9]+ bytes [0-9]+ drop'; then
        printf 'ok\tall\t%s\tthe guard is loaded ahead of reassembly (every IPv6 fragment is dropped)\n' "$_drop"
    else
        printf 'wrong\t-\t%s\tthe guard table is loaded but its rule is not the one f6-heal writes\n' "$_drop"
    fi
}

# Mentat (for Corwin, claude-mythos-5-2)
