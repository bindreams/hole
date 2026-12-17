"""Connector for the #1470 measurement.

serve LABEL REQ_FIFO RESP_FIFO   long-lived: reads "connect PATH TAG" lines, answers on RESP_FIFO
once LABEL PATH TAG              one fresh process, one connect
peer PATH                        connect, then read LOCAL_PEERPID
"""

import errno
import os
import socket
import sys

SOL_LOCAL = 0
LOCAL_PEERPID = 2


def attempt(path):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(path)
        return "OK"
    except OSError as e:
        return "errno=%s(%s)" % (e.errno, errno.errorcode.get(e.errno, "?"))
    finally:
        s.close()


def ident():
    return "pid=%d uid=%d euid=%d gid=%d groups=%s" % (
        os.getpid(),
        os.getuid(),
        os.geteuid(),
        os.getgid(),
        sorted(os.getgroups()),
    )


def serve(label, req_path, resp_path):
    # The driver holds RESP read-write before this starts, and REQ is opened read-write here, so no open blocks.
    req = os.fdopen(os.open(req_path, os.O_RDWR), "r")
    out = os.open(resp_path, os.O_WRONLY)

    def emit(text):
        os.write(out, (text + "\n").encode())

    emit("READY label=%s %s" % (label, ident()))
    while True:
        line = req.readline()
        if not line:
            return
        parts = line.split()
        if parts[:1] == ["exit"]:
            return
        if parts[:1] == ["connect"] and len(parts) == 3:
            emit("RESULT who=%s tag=%s path=%s result=%s %s" % (label, parts[2], parts[1], attempt(parts[1]), ident()))
        else:
            emit("RESULT who=%s bad-request=%r" % (label, line))


def main():
    mode = sys.argv[1]
    if mode == "serve":
        serve(*sys.argv[2:5])
    elif mode == "once":
        label, path, tag = sys.argv[2:5]
        print("RESULT who=%s tag=%s path=%s result=%s %s" % (label, tag, path, attempt(path), ident()), flush=True)
    elif mode == "peer":
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(sys.argv[2])
        print("PEER own_pid=%d LOCAL_PEERPID=%d" % (os.getpid(), s.getsockopt(SOL_LOCAL, LOCAL_PEERPID)), flush=True)
    else:
        sys.exit("bad mode")


main()
