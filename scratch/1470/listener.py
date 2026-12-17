"""Bind and listen at PATH as a daemon; the parent returns once the child listens and prints the child's pid.

Usage: listener.py PATH
"""

import os
import socket
import sys


def main():
    path = sys.argv[1]
    r, w = os.pipe()
    pid = os.fork()
    if pid:
        os.close(w)
        msg = os.read(r, 4096).decode()
        print("%s listener_pid=%d path=%s" % (msg, pid, path), flush=True)
        sys.exit(0 if msg.startswith("ok") else 1)
    os.close(r)
    os.setsid()
    try:
        if os.path.exists(path):
            os.unlink(path)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(path)
        s.listen(16)
    except OSError as e:
        os.write(w, ("err %s" % e).encode())
        os._exit(1)
    os.write(w, b"ok")
    os.close(w)
    devnull = os.open(os.devnull, os.O_RDWR)
    for fd in (0, 1, 2):
        os.dup2(devnull, fd)
    while True:
        c, _ = s.accept()
        c.close()


main()
