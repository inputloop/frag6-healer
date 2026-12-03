#!/usr/bin/env python3
"""spec.py: the promises in RECIPE.org ("What the tools promise"), each
checked by a reader that is neither the tools' language (sh) nor the first
suite's (sh, with Perl beside it).  Python 3, standard library only.

It was added after the first real run of 0.1.0 showed two things the first
suite had let through (P5 and P8).  It builds its own made-up hosts, runs
the tools on them through the same stub commands, and looks only at what a
keeper could look at afterwards: files, the stub kernel's state, exit codes
and the words printed.

  python3 t/spec.py          every promise; exit 0 when all hold
  python3 t/spec.py --list   the promises it reads out of RECIPE.org

Copyright 2026 INPUTLOOP: Corwin Brust <corwin@bru.st>, Bryant Frankford
and Contributors.
SPDX-License-Identifier: GPL-3.0-or-later
"""
import hashlib
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOP = os.environ.get("F6_TOOLS", os.path.dirname(HERE))
STUBS = ("nft ip ss uname zcat id ip6tables-save iptables-save ping systemctl apt-get prove date").split()
VARS = {"nft": "NFT", "ip": "IP", "ss": "SS", "uname": "UNAME", "zcat": "ZCAT", "id": "ID",
        "ip6tables-save": "IP6TABLES_SAVE", "iptables-save": "IPTABLES_SAVE", "ping": "PING",
        "systemctl": "SYSTEMCTL", "apt-get": "APT_GET", "date": "DATE"}
RULESET = """table ip6 filter {
	chain INPUT {
		type filter hook input priority filter; policy drop;
		ct state established,related counter packets 12 bytes 900 accept
	}
}
"""


def promises():
    """The numbered promises, read out of RECIPE.org: {"P1": "words", ...}."""
    text = open(os.path.join(os.path.dirname(HERE), "RECIPE.org")).read()
    section = text.split("* What the tools promise", 1)[1].split("\n* ", 1)[0]
    found = {}
    for m in re.finditer(r"^- (P\d+) :: (.*?)(?=^- P\d+ ::|\Z)", section, re.S | re.M):
        found[m.group(1)] = " ".join(m.group(2).split())
    return found


class Host:
    """One made-up host: exposed unless told otherwise."""

    def __init__(self, base, name, exposed=True, uid=0):
        self.sim = os.path.join(base, name)
        self.root = os.path.join(self.sim, "root")
        os.makedirs(os.path.join(self.sim, "bin"))
        for d in ("proc/sys/net/ipv6/conf/all", "etc/systemd/system", "var/lib"):
            os.makedirs(os.path.join(self.root, d))
        os.makedirs(os.path.join(base, "tmp"), exist_ok=True)
        self.tmp = os.path.join(base, "tmp")
        for c in STUBS:
            p = os.path.join(self.sim, "bin", c)
            with open(p, "w") as f:
                f.write('#!/bin/sh\nexec sh "%s/stubs/_sim.sh" %s "$@"\n' % (HERE, c))
            os.chmod(p, 0o755)
        self.put("root/proc/sys/net/ipv6/conf/all/disable_ipv6", "0\n")
        self.put("root/proc/modules", "nf_defrag_ipv6 1 1 x, Live\nnf_conntrack 1 1 x, Live\nnf_tables 1 1 x, Live\n")
        self.put("uname-r", "6.12.118+deb13-amd64\n")
        self.put("uname-v", "#1 SMP PREEMPT_DYNAMIC Debian 6.12.118-1 (2026-11-20)\n")
        self.put("ruleset", RULESET)
        self.put("addrs", "2: eth0    inet6 2001:db8::77/64 scope global\n")
        self.put("route", "default via fe80::1 dev eth0 metric 1024\n")
        self.put("uid", "%d\n" % uid)
        self.put("calls", "")
        if exposed:
            self.put("hooks", "\t\t-0000000400 ipv6_defrag [nf_defrag_ipv6]\n")
        else:
            self.put("hooks", "\t\t-0000000300 chain ip6 filter PREROUTING [nf_tables]\n")

    def put(self, rel, text):
        with open(os.path.join(self.sim, rel), "w") as f:
            f.write(text)

    def get(self, rel):
        try:
            return open(os.path.join(self.sim, rel)).read().strip()
        except OSError:
            return ""

    def has(self, rel):
        return os.path.exists(os.path.join(self.sim, rel))

    def run(self, tool, *args):
        env = dict(os.environ, SIM=self.sim, F6_ROOT=self.root, TMPDIR=self.tmp,
                   F6_PROVE=os.path.join(self.sim, "bin", "prove"))
        for stub, var in VARS.items():
            env[var] = os.path.join(self.sim, "bin", stub)
        r = subprocess.run(["sh", os.path.join(TOP, "bin", tool)] + list(args), env=env,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
        return r.returncode, r.stdout

    def verdict(self):
        m = re.search(r"^VERDICT ([a-z-]+):", self.run("f6-check")[1], re.M)
        return m.group(1) if m else ""

    def calls(self, pattern):
        return [c for c in self.get("calls").splitlines() if re.search(pattern, c)]

    def tree(self):
        h = hashlib.sha256()
        for d, _, files in sorted(os.walk(self.root)):
            for f in sorted(files):
                h.update(os.path.join(d, f).encode())
                h.update(open(os.path.join(d, f), "rb").read())
        return h.hexdigest()

    def guard(self):
        return self.has("guard")

    def record(self):
        return self.get("root/var/lib/frag6-healer/20261203T000000Z/result")


def check(base):
    said = []

    def need(pid, cond, what):
        said.append((pid, bool(cond), what))

    # P1: reading and the dry run change nothing
    h = Host(base, "p1")
    before = h.tree()
    h.run("f6-check")
    h.run("f6-heal")
    need("P1", h.tree() == before, "no file under the root changed")
    need("P1", not h.calls(r"^nft (-f|delete)"), "nothing was loaded or deleted")
    need("P1", not h.calls(r"^systemctl (enable|disable|start|stop)"), "no unit was touched")

    # P2: one file, checked first, loaded from where it was installed
    h = Host(base, "p2")
    rc, out = h.run("f6-heal", "--apply")
    loads = h.calls(r"^nft -f ")
    checks = h.calls(r"^nft -c -f ")
    all_calls = h.get("calls").splitlines()
    need("P2", rc == 0, "apply on an exposed host exits 0")
    need("P2", len(loads) == 1 and loads[0].endswith("/etc/frag6-healer/frag6.nft"), "exactly one load, of the installed file")
    need("P2", checks and all_calls.index(checks[0]) < all_calls.index(loads[0]), "nft checked a file before any load")

    # P3: what the file is
    text = open(os.path.join(h.root, "etc/frag6-healer/frag6.nft")).read()
    body = re.sub(r"^\s*#.*$", "", text, flags=re.M)
    m = re.search(r"hook (\w+) priority (-?\d+); policy (\w+);", body)
    need("P3", len(re.findall(r"^table ip6 \w+ \{", body, re.M)) == 1, "one ip6 table")
    need("P3", len(re.findall(r"\bchain \w+ \{", body)) == 1, "one chain")
    need("P3", m and m.group(1) == "prerouting" and int(m.group(2)) < -400 and m.group(3) == "accept",
         "on prerouting, below -400, policy accept")
    rules = [l for l in body.split("{")[-1].splitlines() if l.strip() and "type filter" not in l and l.strip() != "}"]
    need("P3", len(rules) == 1 and rules[0].split(" comment")[0].strip().endswith("counter drop"), "one rule, and it drops")
    need("P3", "flush" not in body, "it flushes nothing")

    # P4: after a passing apply on an exposed host
    need("P4", h.verdict() == "guarded", "f6-check says guarded")
    need("P4", h.get("unit-state") == "enabled" and h.get("unit-active") == "active", "the unit is enabled and active")
    need("P4", h.record() == "passed", "the record says passed")

    # P9: a second apply changes nothing
    h.put("calls", "")
    before = h.tree()
    rc, out = h.run("f6-heal", "--apply")
    need("P9", rc == 0 and not h.calls(r"^nft -f ") and h.tree() == before, "the second apply loaded and wrote nothing")

    # P8: revert
    rc, out = h.run("f6-heal", "--revert")
    kept = os.listdir(os.path.join(h.root, "etc/frag6-healer"))
    need("P8", rc == 0 and not h.guard(), "no guard table after revert")
    need("P8", h.get("unit-state") != "enabled", "the unit is not enabled")
    need("P8", h.get("unit-active") != "active", "the unit is not active")
    need("P8", not os.path.exists(os.path.join(h.root, "etc/systemd/system/frag6-healer.service")), "the unit file is out of systemd's folder")
    need("P8", any(k.startswith("frag6.nft.removed-") for k in kept) and any(k.startswith("frag6-healer.service.removed-") for k in kept),
         "both files are kept under other names")
    need("P8", h.record() == "passed", "the record is kept")
    need("P8", h.verdict() == "exposed", "the host reads exposed again")

    # P5: --force where not exposed
    h = Host(base, "p5", exposed=False)
    was = h.verdict()
    rc, out = h.run("f6-heal", "--apply", "--force")
    need("P5", was == "not-exposed", "the host starts not-exposed")
    need("P5", rc == 0, "apply --force exits 0")
    need("P5", h.guard(), "the guard is loaded and stays loaded")
    need("P5", h.get("unit-state") == "enabled", "the unit is enabled")
    need("P5", h.record() == "passed", "the record says passed")
    need("P5", h.verdict() == was, "the verdict is what it was")

    # P6: without --force where not exposed, or fixed
    h = Host(base, "p6", exposed=False)
    before = h.tree()
    rc, out = h.run("f6-heal", "--apply")
    need("P6", rc == 0 and h.tree() == before and not h.guard(), "not exposed: nothing written, nothing loaded")
    h = Host(base, "p6b")
    h.put("uname-v", "#1 SMP PREEMPT_DYNAMIC Debian 6.12.119-1 (2026-12-05)\n")
    before = h.tree()
    rc, out = h.run("f6-heal", "--apply")
    need("P6", rc == 0 and h.tree() == before and not h.guard(), "fixed kernel: nothing written, nothing loaded")

    # P7: every failure after loading leaves nothing behind and says why
    for flag, why in (("load-loses-guard", "the table is not there after loading"),
                      ("guard-breaks-fragments", "ordinary fragments stop passing"),
                      ("load-flushes", "another table vanished"),
                      ("enable-fails", "the unit cannot be enabled")):
        h = Host(base, "p7-" + flag)
        h.put(flag, "")
        rc, out = h.run("f6-heal", "--apply")
        need("P7", rc == 1, why + ": apply exits 1")
        need("P7", not h.guard(), why + ": no guard is left loaded")
        need("P7", h.get("unit-state") != "enabled" and h.get("unit-active") != "active", why + ": no unit is left enabled or active")
        need("P7", h.record().startswith("failed: "), why + ": the record says why")
    h = Host(base, "p7-proof")
    h.put("prove-rc", "1\n")
    before_calls = len(h.calls(r"^nft -f "))
    rc, out = h.run("f6-heal", "--apply")
    need("P7", rc == 1 and not h.guard() and len(h.calls(r"^nft -f ")) == before_calls, "a failed proof: nothing is loaded at all")

    # P10: not root
    h = Host(base, "p10", uid=1000)
    before = h.tree()
    rc1, _ = h.run("f6-heal", "--apply")
    rc2, _ = h.run("f6-heal", "--revert")
    need("P10", rc1 == 77 and rc2 == 77 and h.tree() == before and not h.guard(), "apply and revert refuse and change nothing")

    # P11: no address in anything printed
    h = Host(base, "p11")
    outs = h.run("f6-check")[1] + h.run("f6-heal")[1] + h.run("f6-heal", "--apply")[1] + h.run("f6-heal", "--revert")[1]
    need("P11", "2001:db8" not in outs and "fe80::1" not in outs, "no address is printed by any of the four runs")
    return said


def main():
    spec = promises()
    if "--list" in sys.argv:
        for k in sorted(spec, key=lambda s: int(s[1:])):
            print(k, spec[k])
        return 0
    with tempfile.TemporaryDirectory(prefix="f6-spec.") as base:
        said = check(base)
    bad = 0
    for pid in sorted(spec, key=lambda s: int(s[1:])):
        mine = [s for s in said if s[0] == pid]
        if not mine:
            print("NOT-CHECKED %-4s %s" % (pid, spec[pid]))
            bad += 1
            continue
        failed = [s[2] for s in mine if not s[1]]
        print("%-11s %-4s %s (%d reading(s))" % ("FAIL" if failed else "PASS", pid, spec[pid], len(mine)))
        for f in failed:
            print("            not so: " + f)
        bad += len(failed)
    for pid in sorted(set(s[0] for s in said) - set(spec)):
        print("FAIL        %-4s is checked here but RECIPE.org does not promise it" % pid)
        bad += 1
    print("%d promises, %d readings, %d not holding" % (len(spec), len(said), bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

# Mentat (for Corwin, claude-mythos-5-2)
