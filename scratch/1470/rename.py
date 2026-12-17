"""Items 3 and 7: rename of a listening socket, the folder's kqueue events, and LOCAL_PEERPID. Run as root.

The 2 s waits on kqueue are failure bounds on an event that may never come ("did it fire?"), not synchronization.
"""

import errno
import os
import select
import socket
import stat
import subprocess
import sys

DIR = "/var/run"
TMP = DIR + "/h1470.tmp"
FINAL = DIR + "/h1470r.sock"
STALE_TMP = DIR + "/h1470s.tmp"
STALE = DIR + "/h1470s.sock"
HERE = os.path.dirname(os.path.abspath(__file__))
O_EVTONLY = getattr(os, "O_EVTONLY", 0x8000)
NOTES = {
    "WRITE": select.KQ_NOTE_WRITE,
    "EXTEND": select.KQ_NOTE_EXTEND,
    "ATTRIB": select.KQ_NOTE_ATTRIB,
    "LINK": select.KQ_NOTE_LINK,
    "RENAME": select.KQ_NOTE_RENAME,
    "DELETE": select.KQ_NOTE_DELETE,
}


def say(msg):
    print("M1470 " + msg, flush=True)


def connect(path):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(path)
        return "OK"
    except OSError as e:
        return "errno=%s(%s)" % (e.errno, errno.errorcode.get(e.errno, "?"))
    finally:
        s.close()


def names(fflags):
    return "+".join(n for n, v in NOTES.items() if fflags & v) or "none"


def reads(label, kq_write, kq_all):
    for kq_name, kq in (("NOTE_WRITE-only", kq_write), ("all-notes", kq_all)):
        events = kq.control(None, 32, 2.0)
        say("item=3 read=%s kqueue=%s events=%d %s" % (label, kq_name, len(events), [names(e.fflags) for e in events]))


def listen_at(path):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(path)
    s.listen(16)
    return s


def register(fd, fflags):
    kq = select.kqueue()
    kq.control(
        [select.kevent(fd, filter=select.KQ_FILTER_VNODE, flags=select.KQ_EV_ADD | select.KQ_EV_CLEAR, fflags=fflags)],
        0,
        0,
    )
    return kq


def main():
    for p in (TMP, FINAL, STALE_TMP, STALE):
        if os.path.lexists(p):
            os.unlink(p)
    fd = os.open(DIR, O_EVTONLY)
    kq_write = register(fd, NOTES["WRITE"])
    kq_all = register(fd, sum(NOTES.values()))
    say("item=3 pid=%d registered on %s (O_EVTONLY=0x%x)" % (os.getpid(), DIR, O_EVTONLY))
    reads("baseline-before-bind", kq_write, kq_all)

    s1 = listen_at(TMP)
    say("item=3 bound+listening at %s" % TMP)
    reads("after-bind", kq_write, kq_all)

    os.chmod(TMP, 0o640)
    mode_before = stat.S_IMODE(os.stat(TMP).st_mode)
    say("item=3 mode at temp name before rename: %o" % mode_before)
    reads("after-chmod", kq_write, kq_all)
    say("item=3 connect at FINAL before rename: %s (expect errno=2 ENOENT)" % connect(FINAL))

    os.rename(TMP, FINAL)
    say("item=3 renamed %s -> %s" % (TMP, FINAL))
    reads("after-rename", kq_write, kq_all)
    st = os.stat(FINAL)
    say(
        "item=3 FINAL is_socket=%s mode=%o (set before rename: %o)"
        % (stat.S_ISSOCK(st.st_mode), stat.S_IMODE(st.st_mode), mode_before)
    )
    say("item=3 connect at FINAL after rename: %s" % connect(FINAL))
    say("item=3 connect at old temp name after rename: %s (expect errno=2 ENOENT)" % connect(TMP))

    say("item=7 listener pid=%d" % os.getpid())
    out = subprocess.run([sys.executable, os.path.join(HERE, "conn.py"), "peer", FINAL], capture_output=True, text=True)
    say("item=7 peer process rc=%d stdout=%r stderr=%r" % (out.returncode, out.stdout.strip(), out.stderr.strip()))

    # A stale socket file (bound, then closed, never unlinked) at the final name is replaced by rename.
    stale = listen_at(STALE)
    stale.close()
    say("item=3 stale socket file at %s: exists=%s connect=%s" % (STALE, os.path.lexists(STALE), connect(STALE)))
    s2 = listen_at(STALE_TMP)
    reads("before-stale-rename", kq_write, kq_all)
    try:
        os.rename(STALE_TMP, STALE)
        say("item=3 rename over stale socket: OK, connect at final: %s" % connect(STALE))
    except OSError as e:
        say("item=3 rename over stale socket FAILED: %s" % e)
    reads("after-stale-rename", kq_write, kq_all)

    for p in (TMP, FINAL, STALE_TMP, STALE):
        if os.path.lexists(p):
            os.unlink(p)
    s1.close()
    s2.close()


main()
