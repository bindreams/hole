"""Print every PF_ROUTE message seen while the IPv4 default route is deleted and re-added. Run as root.

Opens the PF_ROUTE socket first, deletes and re-adds the default route in one shell command, then adds and deletes a
sentinel host route (192.0.2.77 via lo0) and reads until the sentinel's RTM_DELETE arrives. Prints raw hex per message
and a best-effort decode.
"""

import re
import socket
import struct
import subprocess

TYPES = {
    1: "RTM_ADD",
    2: "RTM_DELETE",
    3: "RTM_CHANGE",
    4: "RTM_GET",
    5: "RTM_LOSING",
    6: "RTM_REDIRECT",
    7: "RTM_MISS",
    8: "RTM_LOCK",
    9: "RTM_OLDADD",
    10: "RTM_OLDDEL",
    11: "RTM_RESOLVE",
    12: "RTM_NEWADDR",
    13: "RTM_DELADDR",
    14: "RTM_IFINFO",
    15: "RTM_NEWMADDR",
    16: "RTM_DELMADDR",
    18: "RTM_IFINFO2",
    19: "RTM_NEWMADDR2",
    20: "RTM_GET2",
}
RTA = [
    (1, "DST"),
    (2, "GATEWAY"),
    (4, "NETMASK"),
    (8, "GENMASK"),
    (0x10, "IFP"),
    (0x20, "IFA"),
    (0x40, "AUTHOR"),
    (0x80, "BRD"),
]
SENTINEL = b"\xc0\x00\x02\x4d"  # 192.0.2.77
HDR = 92  # sizeof(struct rt_msghdr) with RTM_VERSION 5


def say(msg):
    print("M1470 " + msg, flush=True)


def sh(cmd):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    say("$ %s -> rc=%d\n%s%s" % (cmd, r.returncode, r.stdout, r.stderr))
    return r


def round4(n):
    return 4 if n == 0 else 1 + ((n - 1) | 3)


def decode(msg):
    msglen, version, mtype, index = struct.unpack_from("<HBBH", msg, 0)
    out = "len=%d ver=%d type=%s(%d) index=%d" % (msglen, version, TYPES.get(mtype, "?"), mtype, index)
    if mtype in (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 20) and len(msg) >= HDR:
        flags, addrs, pid, seq, err = struct.unpack_from("<iiiii", msg, 8)
        out += " flags=0x%x addrs=0x%x pid=%d seq=%d errno=%d" % (flags, addrs, pid, seq, err)
        off = HDR
        for bit, name in RTA:
            if not addrs & bit or off >= len(msg):
                continue
            sa_len, fam = msg[off], msg[off + 1]
            raw = msg[off : off + sa_len]
            out += " %s[len=%d fam=%d %s]" % (name, sa_len, fam, raw.hex())
            off += round4(sa_len)
    return out


def main():
    mon = socket.socket(17, socket.SOCK_RAW, 0)  # PF_ROUTE
    say("PF_ROUTE socket open")
    before = sh("route -n get default; netstat -rn -f inet | grep '^default'")
    gw = re.search(r"gateway:\s*(\S+)", before.stdout)
    if not gw:
        say("SKIPPED: no gateway line in `route -n get default`; nothing was changed")
        return
    gw = gw.group(1)
    sh("route -n delete default; route -n add default %s" % gw)
    if sh("route -n get default").returncode != 0:
        say("default route missing after re-add; restoring")
        sh("route -n add default %s" % gw)
    sh("netstat -rn -f inet | grep '^default'")
    sh("route -n add -host 192.0.2.77 -interface lo0; route -n delete -host 192.0.2.77")
    n = 0
    while True:
        msg = mon.recv(65536)
        n += 1
        try:
            d = decode(msg)
        except Exception as e:  # best-effort decode only
            d = "decode failed: %r" % e
        say("msg#%d %s\nM1470   hex=%s" % (n, d, msg.hex()))
        if SENTINEL in msg and len(msg) > 3 and msg[3] == 2:
            say("sentinel RTM_DELETE seen; %d messages" % n)
            return


main()
