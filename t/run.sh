#!/bin/sh
# t/run.sh: every case, against stub commands and a made-up host.
#   sh t/run.sh               run the cases
#   sh t/run.sh --prove-red   plant faults in copies of the tools; each must be caught
# Nothing here touches the machine's own rules: the commands are stubs
# (t/stubs/_sim.sh) and every path sits under a temporary folder.
# The packets-against-a-real-kernel proof is t/live.sh, which needs root.
#
# Copyright 2026 INPUTLOOP: Corwin Brust <corwin@bru.st>, Bryant Frankford
# and Contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

set -u
here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/.." && pwd)
TOOLS=$top
quiet=no
case ${1:-} in
    --prove-red) mode=red ;;
    --tools) mode=run; TOOLS=$2; quiet=yes ;;
    '') mode=run ;;
    *) echo "usage: sh t/run.sh [--prove-red]" >&2; exit 64 ;;
esac

W=$(mktemp -d "${TMPDIR:-/tmp}/f6-test.XXXXXX") || exit 70
trap 'rm -rf "$W"' EXIT

# ---------------------------------------------------------------- planted faults
if [ "$mode" = red ]; then
    n=0 missed=0
    plant() {  # plant NAME FILE SED-EXPRESSION
        n=$((n + 1))
        d=$W/red$n; mkdir -p "$d"; cp -R "$top/bin" "$top/lib" "$d/"
        sed "$3" "$top/$2" > "$d/$2"
        if cmp -s "$top/$2" "$d/$2"; then
            echo "NOT PLANTED  $1 (the expression changed nothing in $2)"; missed=$((missed + 1)); return
        fi
        if sh "$here/run.sh" --tools "$d" >/dev/null 2>&1; then
            echo "NOT CAUGHT   $1"; missed=$((missed + 1))
        else
            echo "caught       $1"
        fi
    }
    plant "the guard is placed after reassembly"            lib/f6-common.sh 's/^F6_PRIO=-450/F6_PRIO=-300/'
    plant "the rule also drops ordinary fragments"          lib/f6-common.sh "s/_match='ip6 nexthdr != 44 exthdr frag exists'/_match='exthdr frag exists'/"
    plant "the rule accepts in place of dropping"           lib/f6-common.sh 's/counter drop comment/counter accept comment/'
    plant "6.12.118 is called fixed (off by one)"           lib/f6-common.sh 's/^6\.12 119/6.12 118/'
    plant "an unlisted old branch is called fixed"          lib/f6-common.sh 's/\[ -n "\$_need" \] || return 1/[ -n "$_need" ] || return 0/'
    plant "a vendor kernel number is trusted"               lib/f6-common.sh 's/\*\[!0-9.\]\*) ;;/*[!0-9.]*) _up=6.12.200 ;;/'
    plant "IPv6 switched off is read as on"                 lib/f6-common.sh 's/= 1 \]; then/= 2 ]; then/'
    plant "a private address is counted as routable"        lib/f6-common.sh "s/grep -c '\^\[23\]'/grep -c '^[23f]'/"
    plant "a hook in use is read as not in use"             lib/f6-common.sh "s/grep -q 'ipv6_defrag'/grep -q 'no_such_hook'/"
    plant "a guard at the wrong priority is called ok"      lib/f6-common.sh 's/(-450|raw - 150);/(-[0-9]+|raw - 150);/'
    plant "f6-check calls an exposed host not exposed"      bin/f6-check 's/verdict=exposed; code=1/verdict=not-exposed; code=0/'
    plant "f6-check ignores the order in the hook list"     bin/f6-check 's/behind) f6_line FAIL order \(.*\); gstate=wrong ;;/behind) f6_line PASS order \1 ;;/'
    plant "the dry run writes the table file"               bin/f6-heal 's/^    echo "== --apply would write/    mkdir -p "$F6_ETC"; f6_table_text "$mode" > "$F6_FILE"; echo "== --apply would write/'
    plant "apply goes ahead where the proof failed"         bin/f6-heal 's/^        0) ;;$/        0|1) ;;/'
    plant "apply does not look at the guard after loading"  bin/f6-heal 's/\[ "\$gstate" = ok \] || fail=/[ "$gstate" = ok ] || true=/'
    plant "apply does not compare the readings"             bin/f6-heal 's/\[ -n "\$w" \] \&\& fail=\$w/[ -n "$w" ] \&\& true/'
    plant "a failed apply leaves the guard loaded"          bin/f6-heal 's/^        do_revert failed$/        : do_revert failed/'
    plant "revert leaves the boot unit enabled"             bin/f6-heal 's/\$SYSTEMCTL disable "\$F6_UNIT"/: disable "$F6_UNIT"/'
    plant "a package service that came enabled is left enabled"  bin/f6-heal 's/\$SYSTEMCTL disable nftables.service/: disable nftables.service/'
    plant "an install that lost the rules is not noticed"   bin/f6-heal '/^        if { \[ "\$r4" -gt 0 \]/s/= 0 \]/= x ]/g'
    plant "a --force run on a host that is not exposed is undone"  bin/f6-heal 's/^        exposed|exposed-on-link|guarded)$/        *)/'
    plant "revert leaves the unit active in systemd"        bin/f6-heal 's/\$SYSTEMCTL stop "\$F6_UNIT"/: stop "$F6_UNIT"/'
    plant "apply runs without root"                         bin/f6-heal 's/^    \[ "\$(\$ID -u)" = 0 \] \&\& return 0$/    return 0/'
    echo "$n planted faults, $missed not caught"
    [ $missed = 0 ]; exit $?
fi

# ---------------------------------------------------------------- the made-up host
cases=0 failed=0
ok() { cases=$((cases + 1)); [ "$quiet" = yes ] || echo "ok    $1"; }
no() { cases=$((cases + 1)); failed=$((failed + 1)); echo "FAIL  $1"; [ -n "${2:-}" ] && sed 's/^/        /' "$2" | head -30; }
is() { if [ "$2" = "$3" ]; then ok "$1"; else no "$1 (wanted '$2', got '$3')" "${4:-}"; fi; }
has() { if grep -Eq -- "$2" "$3"; then ok "$1"; else no "$1 (no line matches: $2)" "$3"; fi; }
hasnt() { if grep -Eq -- "$2" "$3"; then no "$1 (a line matches: $2)" "$3"; else ok "$1"; fi; }

host() {  # host NAME: a fresh exposed host: Debian 6.12.118, routable IPv6, hook in use, an IPv6 firewall
    SIM=$W/$1; export SIM
    R=$SIM/root
    mkdir -p "$SIM/bin" "$R/proc/sys/net/ipv6/conf/all" "$R/etc" "$R/var/lib" "$R/etc/systemd/system" "$W/tmp"
    for c in nft ip ss uname zcat id ip6tables-save iptables-save ping systemctl apt-get prove date; do
        printf '#!/bin/sh\nexec sh "%s/stubs/_sim.sh" %s "$@"\n' "$here" "$c" > "$SIM/bin/$c"
        chmod +x "$SIM/bin/$c"
    done
    cp "$SIM/bin/nft" "$SIM/bin/nft.kept"
    echo 0 > "$R/proc/sys/net/ipv6/conf/all/disable_ipv6"
    printf 'nf_defrag_ipv6 24576 1 nf_conntrack, Live\nnf_conntrack 200000 3 x, Live\nnf_tables 300000 50 x, Live\n' > "$R/proc/modules"
    echo '6.12.118+deb13-amd64' > "$SIM/uname-r"
    echo '#1 SMP PREEMPT_DYNAMIC Debian 6.12.118-1 (2026-11-20)' > "$SIM/uname-v"
    printf '\t\t-0000000400 ipv6_defrag [nf_defrag_ipv6]\n\t\t-0000000200 ipv6_conntrack_in [nf_conntrack]\n' > "$SIM/hooks"
    cat > "$SIM/ruleset" <<'EOF'
table ip6 filter {
	chain INPUT {
		type filter hook input priority filter; policy drop;
		ct state established,related counter packets 12 bytes 900 accept
		udp dport 53 counter packets 1 bytes 80 accept
	}
}
table ip filter {
	chain INPUT {
		type filter hook input priority filter; policy drop;
	}
}
EOF
    echo '2: eth0    inet6 2001:db8::10/64 scope global \       valid_lft forever preferred_lft forever' > "$SIM/addrs"
    echo 'default via fe80::1 dev eth0 metric 1024 pref medium' > "$SIM/route"
    echo 'udp UNCONN 0 0 [::]:53 [::]:*' > "$SIM/ss"
    : > "$SIM/calls"
}
env_run() {  # env_run TOOL ARGS...: run a tool on the made-up host
    _t=$1; shift
    F6_ROOT=$SIM/root NFT=$SIM/bin/nft IP=$SIM/bin/ip SS=$SIM/bin/ss UNAME=$SIM/bin/uname ZCAT=$SIM/bin/zcat \
    ID=$SIM/bin/id IP6TABLES_SAVE=$SIM/bin/ip6tables-save IPTABLES_SAVE=$SIM/bin/iptables-save PING=$SIM/bin/ping SYSTEMCTL=$SIM/bin/systemctl \
    APT_GET=$SIM/bin/apt-get DATE=$SIM/bin/date F6_PROVE=$SIM/bin/prove TMPDIR=$W/tmp \
        sh "$TOOLS/bin/$_t" "$@"
}
check() { env_run f6-check > "$SIM/out" 2>&1; rc=$?; }
heal() { env_run f6-heal "$@" > "$SIM/out" 2>&1; rc=$?; }
verdict() { sed -n 's/^VERDICT \([a-z-]*\):.*/\1/p' "$SIM/out"; }
tree() { (cd "$SIM/root" && find . -type f | sort | xargs cat 2>/dev/null | sha256sum | cut -c1-16); }
REC=var/lib/frag6-healer/20261203T000000Z

# ---------------------------------------------------------------- f6-check: the kernel
host k1; check
is "check: Debian 6.12.118, exposed to the internet" exposed "$(verdict)" "$SIM/out"
is "check: exposed exits 1" 1 "$rc"
has "check: says the kernel is before the fix" '^WARN +kernel .*6\.12\.118, which is before the fix' "$SIM/out"
has "check: the hook was read, not guessed" '^PASS +hook .*ipv6_defrag' "$SIM/out"
hasnt "check: prints no address" '2001:db8' "$SIM/out"
hasnt "check: as root, no line about root" '^NOT-CHECKED +root' "$SIM/out"
host k1b; echo 1000 > "$SIM/uid"; check
has "check: not as root, says what that costs" '^NOT-CHECKED +root' "$SIM/out"

host k2; echo '#1 SMP PREEMPT_DYNAMIC Debian 6.12.119-1 (2026-12-05)' > "$SIM/uname-v"; echo '6.12.119+deb13-amd64' > "$SIM/uname-r"; check
is "check: Debian 6.12.119 is fixed" fixed "$(verdict)" "$SIM/out"
is "check: fixed exits 0" 0 "$rc"

host k3; echo '#1 SMP PREEMPT_DYNAMIC Debian 6.1.192-3 (2026-11-26)' > "$SIM/uname-v"; echo '6.1.0-57-amd64' > "$SIM/uname-r"; check
is "check: Debian 6.1.192 is not fixed" exposed "$(verdict)" "$SIM/out"
host k4; echo '#1 SMP PREEMPT_DYNAMIC Debian 6.1.193-1 (2026-12-05)' > "$SIM/uname-v"; echo '6.1.0-58-amd64' > "$SIM/uname-r"; check
is "check: Debian 6.1.193 is fixed" fixed "$(verdict)" "$SIM/out"

host k5; echo '#151-Ubuntu SMP PREEMPT_DYNAMIC Wed Nov 11 01:28:36 UTC 2026' > "$SIM/uname-v"; echo '6.8.0-151-generic' > "$SIM/uname-r"; check
is "check: an Ubuntu kernel number is not trusted either way" exposed "$(verdict)" "$SIM/out"
has "check: and says it cannot tell" '^NOT-CHECKED +kernel .*vendor build' "$SIM/out"

host k6; echo '#151-Ubuntu SMP' > "$SIM/uname-v"; echo '6.8.0-160-generic' > "$SIM/uname-r"
mkdir -p "$SIM/root/usr/share/doc/linux-modules-6.8.0-160-generic"
printf 'linux (6.8.0-160.170) noble; urgency=medium\n    - netfilter: nf_conntrack: avoid truncating IPv6 nexthdr offset\n' > "$SIM/root/usr/share/doc/linux-modules-6.8.0-160-generic/changelog.Debian"
check
is "check: a changelog that names the fix means fixed" fixed "$(verdict)" "$SIM/out"

host k7; echo '#1 SMP PREEMPT_DYNAMIC PMX 7.0.14-26 (2026-10-22T18:45Z)' > "$SIM/uname-v"; echo '7.0.14-26-pve' > "$SIM/uname-r"; check
is "check: a Proxmox kernel number is not trusted" exposed "$(verdict)" "$SIM/out"

host k8; echo '#1 SMP' > "$SIM/uname-v"; echo '6.17.13' > "$SIM/uname-r"; check
is "check: plain 6.17.13 (a branch with no fixed release) is not fixed" exposed "$(verdict)" "$SIM/out"
host k9; echo '#1 SMP' > "$SIM/uname-v"; echo '7.4.0' > "$SIM/uname-r"; check
is "check: plain 7.4.0 is fixed" fixed "$(verdict)" "$SIM/out"
host k10; echo '#1 SMP' > "$SIM/uname-v"; echo '5.10.274' > "$SIM/uname-r"; check
is "check: plain 5.10.274 is not fixed" exposed "$(verdict)" "$SIM/out"
host k11; echo '#1 SMP' > "$SIM/uname-v"; echo '7.3.6' > "$SIM/uname-r"; check
is "check: plain 7.3.6 is fixed" fixed "$(verdict)" "$SIM/out"

# the second reader holds its own copy of the version table
if command -v perl >/dev/null 2>&1; then
    for v in 5.10.274 5.10.275 5.15.225 5.15.226 6.1.192 6.1.193 6.6.162 6.6.163 6.12.118 6.12.119 \
             6.17.13 6.18.64 6.18.65 7.0.14 7.3.5 7.3.6 7.4.0 8.0.1 5.4.300 6.13.0; do
        a=$( . "$TOOLS/lib/f6-common.sh"; if f6_upstream_fixed "$v"; then echo fixed; else echo not-fixed; fi )
        b=$(perl "$here/crosscheck.pl" fixed "$v")
        is "second reader agrees on $v ($b)" "$b" "$a"
    done
else
    no "perl is not here: the second reader did not run"
fi

# ---------------------------------------------------------------- f6-check: exposure
host e1; echo 1 > "$SIM/root/proc/sys/net/ipv6/conf/all/disable_ipv6"; check
is "check: IPv6 switched off is not exposed" not-exposed "$(verdict)" "$SIM/out"
is "check: not exposed exits 0" 0 "$rc"

host e2; rm -rf "$SIM/root/proc/sys/net/ipv6"; check
is "check: a kernel without IPv6 is not exposed" not-exposed "$(verdict)" "$SIM/out"

host e3; printf '\t\t-0000000300 chain ip6 filter PREROUTING [nf_tables]\n' > "$SIM/hooks"; check
is "check: IPv6 on but no reassembly hook is not exposed" not-exposed "$(verdict)" "$SIM/out"

host e4; : > "$SIM/addrs"; check
is "check: hook in use, no routable address: exposed on the link only" exposed-on-link "$(verdict)" "$SIM/out"
is "check: on-link exits 3" 3 "$rc"

host e5; echo '2: eth0    inet6 fd12:3456::10/64 scope global' > "$SIM/addrs"; check
is "check: a private address only is exposed (to the private networks)" exposed "$(verdict)" "$SIM/out"
has "check: and says private" 'private' "$SIM/out"

host e6; rm "$SIM/hooks"; check
is "check: hooks unreadable, IPv6 tracking rules found: exposed" exposed "$(verdict)" "$SIM/out"
has "check: the hook line says it was inferred" '^NOT-CHECKED +hook .*track connections' "$SIM/out"

host e7; rm "$SIM/hooks"; printf 'table ip filter {\n}\n' > "$SIM/ruleset"; check
is "check: hooks unreadable, no IPv6 tracking rule: not exposed" not-exposed "$(verdict)" "$SIM/out"

host e8; rm "$SIM/hooks" "$SIM/bin/nft"; printf -- '-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n' > "$SIM/ip6tables"; check
is "check: no nft at all, ip6tables rules track connections: exposed" exposed "$(verdict)" "$SIM/out"
has "check: says the guard cannot be there without nft" 'nft program is not installed' "$SIM/out"

host e9; rm "$SIM/hooks"; : > "$SIM/root/proc/modules"; check
is "check: reassembly module not loaded: not exposed" not-exposed "$(verdict)" "$SIM/out"

host e10; printf 'openvswitch 200000 2 x, Live\n' >> "$SIM/root/proc/modules"; check
has "check: Open vSwitch is called out" '^WARN +openvswitch' "$SIM/out"

host e11; mkdir -p "$SIM/root/var/lib/lxc/101"; check
has "check: containers are called out" '^WARN +namespaces' "$SIM/out"

# ---------------------------------------------------------------- f6-heal: the dry run
host d1; before=$(tree); heal
is "dry run: exits 0" 0 "$rc" "$SIM/out"
is "dry run: writes nothing under the root" "$before" "$(tree)"
hasnt "dry run: loads nothing" '^nft -f' "$SIM/calls"
has "dry run: shows the rule" 'ip6 nexthdr != 44 exthdr frag exists counter drop' "$SIM/out"
has "dry run: shows the priority" 'hook prerouting priority -450' "$SIM/out"
has "dry run: says it would go ahead here" 'would go ahead' "$SIM/out"

host d2; heal --frobnicate
is "an unknown argument is refused" 64 "$rc"
host d3; heal --version
has "--version answers" '^f6-heal \(frag6-healer\) [0-9]' "$SIM/out"

# ---------------------------------------------------------------- f6-heal --apply
host a1; echo 1000 > "$SIM/uid"; before=$(tree); heal --apply
is "apply: not root is refused" 77 "$rc"
is "apply: not root writes nothing" "$before" "$(tree)"

host a2; heal --apply
is "apply: exits 0" 0 "$rc" "$SIM/out"
has "apply: checked the file before loading it" '^nft -c -f ' "$SIM/calls"
has "apply: loaded the file it installed" '^nft -f .*/etc/frag6-healer/frag6\.nft$' "$SIM/calls"
[ -s "$SIM/root/etc/frag6-healer/frag6.nft" ] && ok "apply: the table file is in place" || no "apply: the table file is in place"
[ -s "$SIM/root/etc/systemd/system/frag6-healer.service" ] && ok "apply: the boot unit is in place" || no "apply: the boot unit is in place"
is "apply: the boot unit is enabled" enabled "$(cat "$SIM/unit-state" 2>/dev/null)"
is "apply: the record says passed" passed "$(cat "$SIM/root/$REC/result" 2>/dev/null)"
[ -s "$SIM/root/$REC/before" ] && [ -s "$SIM/root/$REC/after" ] && ok "apply: readings before and after are kept" || no "apply: readings before and after are kept"
has "apply: the proof ran" 'PROVED' "$SIM/out"
check
is "apply: f6-check now says guarded" guarded "$(verdict)" "$SIM/out"
is "apply: guarded exits 0" 0 "$rc"
has "apply: the guard is ahead of reassembly in the hook list" '^PASS +order' "$SIM/out"
has "apply: it comes back at boot" '^PASS +persist' "$SIM/out"
if command -v perl >/dev/null 2>&1; then
    perl "$here/crosscheck.pl" table "$SIM/root/etc/frag6-healer/frag6.nft" narrow > "$SIM/xc" 2>&1
    is "second reader: the table file means what it should" 0 "$?" "$SIM/xc"
    perl "$here/crosscheck.pl" unit "$SIM/root/etc/systemd/system/frag6-healer.service" > "$SIM/xc" 2>&1
    is "second reader: the boot unit loads that file before the network" 0 "$?" "$SIM/xc"
fi
: > "$SIM/calls"; heal --apply
is "apply again: exits 0" 0 "$rc" "$SIM/out"
has "apply again: says nothing to do" 'Nothing to do' "$SIM/out"
hasnt "apply again: loads nothing" '^nft -f' "$SIM/calls"

host a3; echo 5 > "$SIM/dropped"; heal --apply; check
has "check: a guard that has dropped fragments says so" '^WARN +dropped .*5 fragment' "$SIM/out"

host a4; heal --apply --all-fragments
is "apply --all-fragments: exits 0" 0 "$rc" "$SIM/out"
has "apply --all-fragments: the rule has no first-header test" '^[[:space:]]*exthdr frag exists counter drop' "$SIM/root/etc/frag6-healer/frag6.nft"
if command -v perl >/dev/null 2>&1; then
    perl "$here/crosscheck.pl" table "$SIM/root/etc/frag6-healer/frag6.nft" all > "$SIM/xc" 2>&1
    is "second reader: the all-fragments file means what it should" 0 "$?" "$SIM/xc"
fi
check
is "apply --all-fragments: guarded" guarded "$(verdict)" "$SIM/out"

host a5; echo 1 > "$SIM/root/proc/sys/net/ipv6/conf/all/disable_ipv6"; heal --apply
is "apply where not exposed: exits 0" 0 "$rc" "$SIM/out"
has "apply where not exposed: says nothing to do" 'nothing to do here' "$SIM/out"
hasnt "apply where not exposed: loads nothing" '^nft -f' "$SIM/calls"
heal --apply --force
has "apply --force where not exposed: loads the guard" 'going ahead on --force' "$SIM/out"
is "apply --force where not exposed: exits 0" 0 "$rc" "$SIM/out"
is "apply --force where not exposed: the record says passed" passed "$(cat "$SIM/root/$REC/result" 2>/dev/null)"
[ -e "$SIM/guard" ] && ok "apply --force where not exposed: the guard stays loaded" || no "apply --force where not exposed: the guard stays loaded"
is "apply --force where not exposed: the boot unit is enabled" enabled "$(cat "$SIM/unit-state" 2>/dev/null)"
check
is "apply --force where not exposed: the verdict stays not-exposed" not-exposed "$(verdict)" "$SIM/out"
has "apply --force where not exposed: f6-check sees the guard" '^PASS +guard +the guard is loaded' "$SIM/out"

host a6; echo '#1 SMP PREEMPT_DYNAMIC Debian 6.12.119-1 (2026-12-05)' > "$SIM/uname-v"; heal --apply
has "apply on a fixed kernel: nothing to do" 'nothing to do here \(verdict: fixed\)' "$SIM/out"

host a7; : > "$SIM/addrs"; heal --apply
is "apply where exposed on the link: goes ahead" 0 "$rc" "$SIM/out"
is "apply where exposed on the link: passed" passed "$(cat "$SIM/root/$REC/result" 2>/dev/null)"

host a8; rm "$SIM/bin/nft" "$SIM/hooks"; printf -- '-A INPUT -m conntrack --ctstate ESTABLISHED -j ACCEPT\n' > "$SIM/ip6tables"; heal --apply
is "apply without nft: exits 66" 66 "$rc" "$SIM/out"
has "apply without nft: says what to do" 'install-nft' "$SIM/out"
[ ! -e "$SIM/root/etc/frag6-healer/frag6.nft" ] && ok "apply without nft: writes no table file" || no "apply without nft: writes no table file"
heal --apply --install-nft
is "apply --install-nft where the package will not install: exits 66" 66 "$rc" "$SIM/out"
touch "$SIM/apt-works"; heal --apply --install-nft
is "apply --install-nft: installs, then applies" 0 "$rc" "$SIM/out"
has "apply --install-nft: leaves the package's own service alone, and says so" 'left as it came' "$SIM/out"

nonft() { rm "$SIM/bin/nft" "$SIM/hooks"; printf -- '-A INPUT -m conntrack --ctstate ESTABLISHED -j ACCEPT\n' > "$SIM/ip6tables"; printf -- '-A INPUT -j DROP\n' > "$SIM/iptables"; touch "$SIM/apt-works"; }
host a8b; nonft; touch "$SIM/apt-enables-service"; heal --apply --install-nft
is "apply --install-nft where the package's service comes enabled: still applies" 0 "$rc" "$SIM/out"
is "apply --install-nft where the package's service comes enabled: it is disabled again" disabled "$(cat "$SIM/nftables-state")"
has "apply --install-nft where the package's service comes enabled: says so" 'came ENABLED and is now disabled' "$SIM/out"
host a8c; nonft; touch "$SIM/apt-flushes"; heal --apply --install-nft
is "apply --install-nft where the install lost the firewall's rules: exits 1" 1 "$rc" "$SIM/out"
has "apply --install-nft where the install lost the firewall's rules: says so" 'holds none now' "$SIM/out"
hasnt "apply --install-nft where the install lost the firewall's rules: loads nothing" '^nft -f' "$SIM/calls"

host a9; echo 1 > "$SIM/prove-rc"; heal --apply
is "apply where the proof fails: exits 1" 1 "$rc" "$SIM/out"
hasnt "apply where the proof fails: loads nothing" '^nft -f' "$SIM/calls"
host a10; echo 66 > "$SIM/prove-rc"; heal --apply
is "apply where the proof cannot run: goes on, and says so" 0 "$rc" "$SIM/out"
has "apply where the proof cannot run: says so" 'could not run here' "$SIM/out"
host a11; heal --apply --no-prove
has "apply --no-prove: says it was skipped" 'proof: skipped' "$SIM/out"
hasnt "apply --no-prove: does not run it" '^prove ' "$SIM/calls"

host a12; echo 1 > "$SIM/nft-check-rc"; heal --apply
is "apply where nft refuses the file: exits 1" 1 "$rc" "$SIM/out"
hasnt "apply where nft refuses the file: loads nothing" '^nft -f' "$SIM/calls"
[ ! -e "$SIM/root/etc/frag6-healer/frag6.nft" ] && ok "apply where nft refuses the file: installs no table file" || no "apply where nft refuses the file: installs no table file"

host a13; touch "$SIM/load-loses-guard"; heal --apply
is "apply where the table is not there after loading: exits 1" 1 "$rc" "$SIM/out"
has "apply where the table is not there after loading: says FAILED and reverted" 'reverted' "$SIM/out"
has "apply where the table is not there after loading: it was the look at the guard that said so" 'FAILED: after loading, the guard table ip6 frag6_healer is not loaded' "$SIM/out"
[ ! -e "$SIM/root/etc/frag6-healer/frag6.nft" ] && ok "a failed apply leaves no table file in place" || no "a failed apply leaves no table file in place"
[ ! -e "$SIM/root/etc/systemd/system/frag6-healer.service" ] && ok "a failed apply leaves no boot unit" || no "a failed apply leaves no boot unit"
host a13b; touch "$SIM/enable-fails"; heal --apply
[ "$(cat "$SIM/unit-active" 2>/dev/null)" != active ] && ok "a failed apply leaves no unit active" || no "a failed apply leaves no unit active"

host a14; touch "$SIM/guard-breaks-fragments"; heal --apply
is "apply where ordinary fragments stop passing: exits 1" 1 "$rc" "$SIM/out"
has "apply where ordinary fragments stop passing: names the reading" 'ping6-gateway-fragmented answered before and does not now' "$SIM/out"
[ ! -e "$SIM/guard" ] && ok "apply where ordinary fragments stop passing: the guard is gone again" || no "apply where ordinary fragments stop passing: the guard is gone again"
is "apply where ordinary fragments stop passing: the record says why" 'failed: ping6-gateway-fragmented answered before and does not now' "$(cat "$SIM/root/$REC/result" 2>/dev/null)"

host a15; touch "$SIM/big-ping-never"; heal --apply
is "apply where the big ping never answered: that reading is not held against the guard" 0 "$rc" "$SIM/out"

host a16; touch "$SIM/load-flushes"; heal --apply
is "apply where another table vanished during the load: exits 1" 1 "$rc" "$SIM/out"
has "apply where another table vanished: names it" 'the table ip6/filter was there before and is gone now' "$SIM/out"

host a17; touch "$SIM/enable-fails"; heal --apply
is "apply where the boot unit cannot be enabled: exits 1 and reverts" 1 "$rc" "$SIM/out"
[ ! -e "$SIM/guard" ] && ok "apply where the boot unit cannot be enabled: the guard is gone again" || no "apply where the boot unit cannot be enabled: the guard is gone again"

# a second apply that fails puts the earlier guard back
host a18; heal --apply; touch "$SIM/all-guard-breaks-fragments"; heal --apply --all-fragments
is "a failed change of mode exits 1" 1 "$rc" "$SIM/out"
has "a failed change of mode puts the earlier guard back" 'earlier guard is loaded again' "$SIM/out"
has "and the file in place is the earlier one" 'ip6 nexthdr != 44' "$SIM/root/etc/frag6-healer/frag6.nft"

# ---------------------------------------------------------------- f6-heal --revert
host r1; heal --apply; heal --revert
is "revert: exits 0" 0 "$rc" "$SIM/out"
[ ! -e "$SIM/guard" ] && ok "revert: the guard table is gone" || no "revert: the guard table is gone"
is "revert: the boot unit is disabled" disabled "$(cat "$SIM/unit-state")"
is "revert: the boot unit is not left active" inactive "$(cat "$SIM/unit-active")"
[ ! -e "$SIM/root/etc/systemd/system/frag6-healer.service" ] && ok "revert: the unit file is out of systemd's folder" || no "revert: the unit file is out of systemd's folder"
ls "$SIM/root/etc/frag6-healer/" | grep -q 'frag6.nft.removed-' && ok "revert: the table file is kept under another name" || no "revert: the table file is kept under another name"
[ -s "$SIM/root/$REC/result" ] && ok "revert: the records are kept" || no "revert: the records are kept"
check
is "revert: f6-check says exposed again" exposed "$(verdict)" "$SIM/out"
heal --revert
is "revert twice: exits 0" 0 "$rc" "$SIM/out"

host r2; echo 1000 > "$SIM/uid"; heal --revert
is "revert: not root is refused" 77 "$rc"

# a unit left enabled with no table is a fault f6-check names
host r3; heal --apply; mv "$SIM/guard" "$SIM/guard.flushed"; check
has "check: the unit is enabled but the table is gone" '^FAIL +persist .*something flushed it' "$SIM/out"
is "check: and the host is exposed again" exposed "$(verdict)" "$SIM/out"

# a guard someone loaded at the wrong priority
host r4; heal --apply; sed 's/priority -450/priority -300/' "$SIM/guard" > "$SIM/g2"; mv "$SIM/g2" "$SIM/guard"; check
has "check: a guard behind reassembly is a FAIL" '^FAIL +guard .*not on prerouting at priority -450' "$SIM/out"
is "check: and the host is exposed" exposed "$(verdict)" "$SIM/out"

# the table says -450 but the kernel's own list shows it behind reassembly
host r5; heal --apply; touch "$SIM/hooks-guard-behind"; check
has "check: a guard the kernel lists behind reassembly is a FAIL" '^FAIL +order .*after reassembly' "$SIM/out"
is "check: and the host is exposed" exposed "$(verdict)" "$SIM/out"

# the promises in RECIPE.org, read by a third reader (Python)
if command -v python3 >/dev/null 2>&1; then
    PYTHONDONTWRITEBYTECODE=1 F6_TOOLS=$TOOLS python3 "$here/spec.py" > "$W/spec.out" 2>&1
    is "third reader: every promise in RECIPE.org holds" 0 "$?" "$W/spec.out"
else
    no "python3 is not here: the third reader did not run"
fi

host s1; heal --status
has "--status runs f6-check" '^VERDICT exposed' "$SIM/out"

echo "$cases cases, $failed failed"
[ $failed = 0 ]

# Mentat (for Corwin, claude-mythos-5-2)
