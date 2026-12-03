#!/usr/bin/perl
# crosscheck.pl: a second reader, in another language, of what the shell
# tools write and decide.  It shares no code with them and holds its own
# copy of every number.
#
#   crosscheck.pl fixed X.Y.Z        prints "fixed" or "not-fixed"
#   crosscheck.pl table FILE MODE    does this nft file mean what the guard
#                                    must mean?  MODE is narrow or all
#   crosscheck.pl unit FILE          does this unit load the guard at boot,
#                                    before the network?
# Exit 0 yes, 1 no (each objection on its own line).
#
# Copyright 2026 INPUTLOOP: Corwin Brust <corwin@bru.st>, Bryant Frankford
# and Contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
use strict;
use warnings;

# First fixed release per stable branch, typed here from the CVE record
# (kernel.org, 2026-11-30), not copied from lib/f6-common.sh.
my %first_fixed = (
    '5.10' => 275, '5.15' => 226, '6.1' => 193, '6.6' => 163,
    '6.12' => 119, '6.18' => 65,  '7.3' => 6,
);
my @mainline_fixed = (7, 4);    # 7.4 and every later branch
my $REASSEMBLY = -400;          # NF_IP6_PRI_CONNTRACK_DEFRAG
my $FRAGMENT   = 44;            # the IPv6 Fragment header's number

sub fixed {
    my ($v) = @_;
    my ($x, $y, $z) = $v =~ /^(\d+)\.(\d+)\.(\d+)$/ or die "crosscheck: not a version: $v\n";
    return 1 if $x > $mainline_fixed[0] || ($x == $mainline_fixed[0] && $y >= $mainline_fixed[1]);
    my $need = $first_fixed{"$x.$y"};
    return defined $need && $z >= $need ? 1 : 0;
}

sub slurp { my ($f) = @_; open my $h, '<', $f or die "crosscheck: $f: $!\n"; local $/; my $t = <$h>; return $t }

sub table {
    my ($file, $mode) = @_;
    my @no;
    my $t = slurp($file);
    $t =~ s/^\s*#.*$//mg;    # comments are not rules
    my @tables = $t =~ /^table\s+(\S+)\s+(\S+)\s*\{/mg;
    push @no, "it must define exactly one table" unless @tables == 2;
    push @no, "the table must be in the ip6 family" unless ($tables[0] // '') eq 'ip6';
    my $name = $tables[1] // '';
    push @no, "it must clear its own earlier copy first (table, then delete table, then the table)"
        unless $t =~ /^table ip6 \Q$name\E\s*\n\s*delete table ip6 \Q$name\E\s*$/m;
    push @no, "it must not flush or delete anything but its own table"
        if $t =~ /\bflush\b/ || grep { $_ ne $name } ($t =~ /^\s*delete\s+table\s+\S+\s+(\S+)/mg);
    my @chains = $t =~ /\bchain\s+\S+\s*\{/g;
    push @no, "it must have exactly one chain" unless @chains == 1;
    if ($t =~ /type\s+filter\s+hook\s+(\S+)\s+priority\s+(-?\d+)\s*;\s*policy\s+(\w+)\s*;/) {
        my ($hook, $prio, $policy) = ($1, $2, $3);
        push @no, "the chain must hook prerouting (it hooks $hook)" unless $hook eq 'prerouting';
        push @no, "the chain must run before reassembly at $REASSEMBLY (its priority is $prio)" unless $prio < $REASSEMBLY;
        push @no, "the chain's policy must be accept, so that only its one rule drops (it is $policy)" unless $policy eq 'accept';
    } else {
        push @no, "the chain has no 'type filter hook ... priority N; policy ...;' line with a plain number";
    }
    # the rules: every line inside the chain that is not its type line
    my ($body) = $t =~ /\bchain\s+\S+\s*\{(.*?)\n\s*\}/s;
    my @rules = grep { /\S/ && !/^\s*type\s/ } split /\n/, ($body // '');
    push @no, "the chain must hold exactly one rule (it holds " . scalar(@rules) . ")" unless @rules == 1;
    my $r = $rules[0] // '';
    $r =~ s/\s+comment\s+"[^"]*"//;
    $r =~ s/^\s+|\s+$//g;
    my $want = $mode eq 'all'
        ? "exthdr frag exists counter drop"
        : "ip6 nexthdr != $FRAGMENT exthdr frag exists counter drop";
    push @no, "the rule must be exactly: $want (it is: $r)" unless $r eq $want;
    return @no;
}

sub unit {
    my ($file) = @_;
    my @no;
    my $t = slurp($file);
    push @no, "it must be a oneshot that stays active" unless $t =~ /^Type=oneshot$/m && $t =~ /^RemainAfterExit=yes$/m;
    push @no, "it must load /etc/frag6-healer/frag6.nft with nft -f"
        unless $t =~ m{^ExecStart=\S*/nft -f /etc/frag6-healer/frag6\.nft$}m;
    push @no, "stopping it must delete only its own table"
        unless $t =~ m{^ExecStop=\S*/nft delete table ip6 frag6_healer$}m;
    push @no, "it must come before the network (Before=network-pre.target)" unless $t =~ /^Before=.*\bnetwork-pre\.target\b/m;
    push @no, "it must be wanted by an early target" unless $t =~ /^WantedBy=sysinit\.target$/m;
    push @no, "it must not flush" if $t =~ /flush/;
    return @no;
}

my $what = shift // '';
if ($what eq 'fixed') {
    print fixed(shift) ? "fixed\n" : "not-fixed\n";
    exit 0;
}
my @no = $what eq 'table' ? table(@ARGV) : $what eq 'unit' ? unit(@ARGV) : die "usage: crosscheck.pl fixed V | table FILE MODE | unit FILE\n";
print "$_\n" for @no;
print "agrees\n" unless @no;
exit(@no ? 1 : 0);

# Mentat (for Corwin, claude-mythos-5-2)
