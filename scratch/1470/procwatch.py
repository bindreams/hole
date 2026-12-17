"""Register EVFILT_PROC NOTE_EXIT on PID from this (not the parent) process, run CMD, report whether the event fired.

Usage: procwatch.py PID CMD   (CMD is a shell string; run as root)
The 10 s wait is the failure bound on an event that may never come.
"""

import errno
import select
import subprocess
import sys
import time


def say(msg):
    print("M1470 " + msg, flush=True)


def main():
    pid = int(sys.argv[1])
    cmd = sys.argv[2]
    kq = select.kqueue()
    ev = select.kevent(
        pid, filter=select.KQ_FILTER_PROC, flags=select.KQ_EV_ADD | select.KQ_EV_ONESHOT, fflags=select.KQ_NOTE_EXIT
    )
    registered = False
    try:
        kq.control([ev], 0, 0)
        registered = True
        say("procwatch pid=%d NOTE_EXIT registered" % pid)
    except OSError as e:
        say(
            "procwatch pid=%d NOTE_EXIT register FAILED errno=%s(%s)"
            % (pid, e.errno, errno.errorcode.get(e.errno, "?"))
        )
    t0 = time.monotonic()
    say("procwatch running: %s" % cmd)
    rc = subprocess.run(cmd, shell=True).returncode
    say("procwatch command rc=%d after %.2fs" % (rc, time.monotonic() - t0))
    if registered:
        events = kq.control(None, 1, 10.0)
        if events:
            say(
                "procwatch pid=%d NOTE_EXIT FIRED after %.2fs, data(wait status)=0x%x"
                % (pid, time.monotonic() - t0, events[0].data)
            )
        else:
            say("procwatch pid=%d NOTE_EXIT did NOT fire within 10 s of the command's end" % pid)


main()
