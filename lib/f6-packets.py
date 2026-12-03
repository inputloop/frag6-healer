#!/usr/bin/env python3
"""f6-packets: the test packets f6-prove sends, and the listener that says
which of them arrived.  Python 3, standard library only.

  f6-packets.py listen PORT OUTFILE SECONDS
  f6-packets.py send DEV SRCMAC DSTMAC SRC DST PORT SHAPE...

Shapes (each is one UDP datagram to PORT whose payload starts "f6t:NAME "):
  plain    one packet, no extension header
  frag     two ordinary fragments: the Fragment header is the first
           extension header, as every normal fragmented packet has it
  pre8     two fragments with an 8-byte Destination Options header in
           front of the Fragment header
  pre256   the same with a 256-byte header in front
  pre520   the same with an 8-byte Hop-by-Hop header and a 512-byte
           Destination Options header in front

These are shapes for testing a packet filter, sent only between two
throwaway network namespaces.  The extra headers are plain padding and the
payload is a fixed marker: nothing here tries to steer the kernel's faulty
write, and f6-prove sends the long shapes only where the faulty code is
not in the path.

Copyright 2026 INPUTLOOP: Corwin Brust <corwin@bru.st>, Bryant Frankford
and Contributors.
SPDX-License-Identifier: GPL-3.0-or-later
"""
import socket
import struct
import sys
import time

UDP, FRAG, HOPOPT, DSTOPT = 17, 44, 0, 60


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def udp(src, dst, port, payload):
    length = 8 + len(payload)
    head = struct.pack("!HHHH", 40000, port, length, 0)
    pseudo = src + dst + struct.pack("!IHBB", length, 0, 0, UDP)
    c = checksum(pseudo + head + payload) or 0xFFFF
    return struct.pack("!HHHH", 40000, port, length, c) + payload


def options(next_header, size):
    """An options header (Hop-by-Hop or Destination) of SIZE bytes, all padding."""
    assert size % 8 == 0 and size >= 8
    left = size - 2
    body = b""
    while left:
        if left == 1:
            body += b"\0"            # Pad1
            left -= 1
        else:
            n = min(left - 2, 255)   # PadN
            body += bytes([1, n]) + b"\0" * n
            left -= 2 + n
    return bytes([next_header, size // 8 - 1]) + body


def ipv6(src, dst, next_header, payload):
    return struct.pack("!IHBB", 0x60000000, len(payload), next_header, 64) + src + dst + payload


def packets(shape, src, dst, port):
    payload = ("f6t:%s " % shape).encode().ljust(1400 if shape != "plain" else 32, b".")
    datagram = udp(src, dst, port, payload)
    if shape == "plain":
        return [ipv6(src, dst, UDP, datagram)]
    # The headers that ride in front of the Fragment header on every fragment.
    if shape == "frag":
        first, pre = FRAG, b""
    elif shape == "pre8":
        first, pre = DSTOPT, options(FRAG, 8)
    elif shape == "pre256":
        first, pre = DSTOPT, options(FRAG, 256)
    elif shape == "pre520":
        first, pre = HOPOPT, options(DSTOPT, 8) + options(FRAG, 512)
    else:
        raise SystemExit("f6-packets: unknown shape: " + shape)
    ident = 0xF6000000 | (sum(shape.encode()) & 0xFFFF)
    cut = 512
    out = []
    for offset, piece, more in ((0, datagram[:cut], 1), (cut, datagram[cut:], 0)):
        fh = struct.pack("!BBHI", UDP, 0, offset | more, ident)   # offset is a multiple of 8
        out.append(ipv6(src, dst, first, pre + fh + piece))
    return out


def send(argv):
    dev, smac, dmac, src, dst, port = argv[:6]
    src = socket.inet_pton(socket.AF_INET6, src)
    dst = socket.inet_pton(socket.AF_INET6, dst)
    frame = bytes.fromhex(dmac.replace(":", "")) + bytes.fromhex(smac.replace(":", "")) + b"\x86\xdd"
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind((dev, 0))
    for shape in argv[6:]:
        for p in packets(shape, src, dst, int(port)):
            s.send(frame + p)
            time.sleep(0.05)
    s.close()


def listen(argv):
    port, outfile, seconds = int(argv[0]), argv[1], float(argv[2])
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.bind(("::", port))
    end = time.time() + seconds
    with open(outfile, "w") as out:
        out.write("listening\n")
        out.flush()
        while time.time() < end:
            s.settimeout(max(0.05, end - time.time()))
            try:
                data, _ = s.recvfrom(65535)
            except socket.timeout:
                break
            if data.startswith(b"f6t:"):
                out.write("got %s %d\n" % (data[4:].split(b" ")[0].decode("ascii", "replace"), len(data)))
                out.flush()


if __name__ == "__main__":
    if len(sys.argv) >= 5 and sys.argv[1] == "listen":
        listen(sys.argv[2:])
    elif len(sys.argv) >= 9 and sys.argv[1] == "send":
        send(sys.argv[2:])
    else:
        raise SystemExit(__doc__)

# Mentat (for Corwin, claude-mythos-5-2)
