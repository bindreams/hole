// #729 Task 0b (macOS): the launchd job under test (`h729 job`) and a member's client (`h729 client ...`).
// Prints raw results; decides nothing. Waits on another process carry a 180 s bound that is reported, never read
// as a result on its own.
#include <errno.h>
#include <fcntl.h>
#include <launch.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define W "/private/tmp/h729b"
#define MARKER "/var/db/h729b/boot-start"
#define BOUND_S 180

static void jlog(const char *fmt, ...) {
    char ts[16], msg[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    time_t t = time(NULL);
    strftime(ts, sizeof ts, "%H:%M:%S", gmtime(&t));
    FILE *f = fopen(W "/journal", "a");
    if (f) {
        fprintf(f, "%s %s\n", ts, msg);
        fclose(f);
    }
}

// One line to the driver's event fifo. The driver holds it open for reading, so this never blocks.
static void ev(const char *fmt, ...) {
    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    int fd = open(W "/ev.fifo", O_WRONLY | O_NONBLOCK);
    if (fd < 0) {
        jlog("ev open failed errno=%d (%s) for: %s", errno, strerror(errno), msg);
        return;
    }
    dprintf(fd, "%s\n", msg);
    close(fd);
}

static const char *marker_state(void) {
    struct stat st;
    return stat(MARKER, &st) == 0 ? "present" : "absent";
}

static int job(void) {
    signal(SIGPIPE, SIG_IGN);
    pid_t me = getpid();
    jlog("JOB start pid=%d ppid=%d uid=%d marker=%s", me, getppid(), getuid(), marker_state());

    int *fds = NULL;
    size_t cnt = 0;
    int rc = launch_activate_socket("Listeners", &fds, &cnt);
    jlog("JOB pid=%d launch_activate_socket(Listeners) rc=%d (%s) cnt=%zu", me, rc, rc ? strerror(rc) : "ok", cnt);
    for (size_t i = 0; i < cnt; i++) {
        struct sockaddr_un sa;
        socklen_t len = sizeof sa;
        memset(&sa, 0, sizeof sa);
        int g = getsockname(fds[i], (struct sockaddr *)&sa, &len);
        jlog("JOB pid=%d fd[%zu]=%d getsockname rc=%d path=%s", me, i, fds[i], g, g == 0 ? sa.sun_path : "?");
    }
    int lfd = cnt > 0 ? fds[0] : -1;
    // Whether a connection was already waiting when this process started: a start with pending=0 was not driven by a
    // connect.
    struct pollfd sp = {lfd, POLLIN, 0};
    int start_pending = lfd < 0 ? -1 : poll(&sp, 1, 0);
    jlog("JOB pid=%d pending_at_start=%d", me, start_pending);
    ev("started pid=%d activate_rc=%d cnt=%zu pending=%d", me, rc, cnt, start_pending);

    int cfd = open(W "/cmd.fifo", O_RDWR);
    FILE *cmds = fdopen(cfd, "r");
    char line[256];
    while (fgets(line, sizeof line, cmds)) {
        line[strcspn(line, "\n")] = 0;
        jlog("JOB pid=%d cmd=%s marker=%s", me, line, marker_state());
        if (strcmp(line, "accept") == 0) {
            if (lfd < 0) {
                ev("accept-failed pid=%d no listener", me);
                continue;
            }
            int c = accept(lfd, NULL, NULL);
            if (c < 0) {
                ev("accept-failed pid=%d errno=%d", me, errno);
                continue;
            }
            char got[256];
            size_t n = 0;
            while (n < sizeof got - 1) {
                ssize_t r = recv(c, got + n, 1, 0);
                if (r <= 0 || got[n] == '\n') break;
                n++;
            }
            got[n] = 0;
            // The event goes out before the reply, so the driver reads it before anything the client sends.
            jlog("JOB pid=%d accepted fd=%d got=%s", me, c, got);
            ev("accepted pid=%d got=%s", me, got);
            // Kept open on purpose: the client sees end-of-stream only when this process ends.
            dprintf(c, "pid=%d got=%s\n", me, got);
        } else if (strcmp(line, "poll") == 0) {
            struct pollfd p = {lfd, POLLIN, 0};
            int n = lfd < 0 ? -1 : poll(&p, 1, 0);
            ev("poll pid=%d pending=%d revents=0x%x", me, n, n > 0 ? p.revents : 0);
        } else if (strcmp(line, "exit0") == 0 || strcmp(line, "exit1") == 0) {
            int code = line[4] - '0';
            jlog("JOB pid=%d exit %d marker=%s", me, code, marker_state());
            ev("exiting pid=%d code=%d", me, code);
            exit(code);
        } else {
            ev("unknown pid=%d cmd=%s", me, line);
        }
    }
    jlog("JOB pid=%d cmd fifo ended", me);
    return 3;
}

static pid_t peerpid(int fd, const char *when) {
    pid_t p = -1;
    socklen_t len = sizeof p;
    int r = getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &p, &len);
    printf("LOCAL_PEERPID %s: rc=%d errno=%d pid=%d\n", when, r, r ? errno : 0, p);
    uid_t u;
    gid_t g;
    if (getpeereid(fd, &u, &g) == 0) printf("getpeereid %s: uid=%d gid=%d\n", when, u, g);
    fflush(stdout);
    return p;
}

// client <socket path> <message> <mode: try|reply|watch>
static int client(const char *path, const char *msg, const char *mode) {
    printf("client uid=%d euid=%d pid=%d mode=%s\n", getuid(), geteuid(), getpid(), mode);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    strncpy(sa.sun_path, path, sizeof sa.sun_path - 1);
    int r = connect(fd, (struct sockaddr *)&sa, sizeof sa);
    printf("connect %s: rc=%d errno=%d (%s)\n", path, r, r ? errno : 0, r ? strerror(errno) : "ok");
    fflush(stdout);
    if (r != 0 || strcmp(mode, "try") == 0) return r ? 1 : 0;

    peerpid(fd, "after connect, before accept");
    dprintf(fd, "%s\n", msg);

    struct pollfd p = {fd, POLLIN, 0};
    int n = poll(&p, 1, BOUND_S * 1000);
    if (n <= 0) {
        printf("reply: none within %ds (poll rc=%d)\n", BOUND_S, n);
        return 1;
    }
    char reply[256];
    ssize_t got = recv(fd, reply, sizeof reply - 1, 0);
    reply[got > 0 ? got : 0] = 0;
    reply[strcspn(reply, "\n")] = 0;
    printf("reply: '%s' (recv=%zd)\n", reply, got);
    pid_t peer = peerpid(fd, "after reply");
    if (strcmp(mode, "watch") != 0) return 0;

    int kq2 = kqueue();
    struct kevent ke2;
    EV_SET(&ke2, peer, EVFILT_PROC, EV_ADD | EV_ONESHOT, NOTE_EXIT | NOTE_EXITSTATUS, 0, NULL);
    int r2 = kevent(kq2, &ke2, 1, NULL, 0, NULL);
    printf("kevent register NOTE_EXIT|NOTE_EXITSTATUS on pid %d (info only): rc=%d errno=%d (%s)\n", peer, r2,
           r2 ? errno : 0, r2 ? strerror(errno) : "ok");
    close(kq2);

    int kq = kqueue();
    struct kevent ke;
    EV_SET(&ke, peer, EVFILT_PROC, EV_ADD | EV_ONESHOT, NOTE_EXIT, 0, NULL);
    int kr = kevent(kq, &ke, 1, NULL, 0, NULL);
    printf("kevent register EVFILT_PROC NOTE_EXIT on pid %d: rc=%d errno=%d (%s)\n", peer, kr, kr ? errno : 0,
           kr ? strerror(errno) : "ok");
    fflush(stdout);
    ev("client-registered pid=%d peer=%d kevent_rc=%d", getpid(), peer, kr);
    if (kr == 0) {
        struct kevent out;
        struct timespec ts = {BOUND_S, 0};
        int k = kevent(kq, NULL, 0, &out, 1, &ts);
        if (k > 0)
            printf("kevent fired: ident=%lu fflags=0x%x data=%ld flags=0x%x\n", (unsigned long)out.ident,
                   out.fflags, (long)out.data, out.flags);
        else
            printf("kevent: no event within %ds (rc=%d errno=%d)\n", BOUND_S, k, k < 0 ? errno : 0);
        fflush(stdout);
    }
    n = poll(&p, 1, BOUND_S * 1000);
    if (n <= 0) {
        printf("end-of-stream: nothing within %ds\n", BOUND_S);
        return 1;
    }
    got = recv(fd, reply, sizeof reply - 1, 0);
    printf("after the job's exit: recv=%zd errno=%d (0 = end-of-stream)\n", got, got < 0 ? errno : 0);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "job") == 0) return job();
    if (argc >= 5 && strcmp(argv[1], "client") == 0) return client(argv[2], argv[3], argv[4]);
    fprintf(stderr, "usage: h729 job | h729 client <path> <msg> <try|reply|watch>\n");
    return 2;
}
