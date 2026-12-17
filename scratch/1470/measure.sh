#!/usr/bin/env bash
# #1470 macOS measurement driver (plan-1470, Task 0). Run as the runner user; each privileged command uses sudo.
# Not hardened with `set -e`: every check prints its raw output and the script goes on. The job's
# timeout-minutes is the bound on a connector that dies mid-run.
set -u
exec 2>&1

HERE=$(cd "$(dirname "$0")" && pwd)
W=/private/tmp/h1470
JOB=com.hole.m1470
PLIST=/Library/LaunchDaemons/$JOB.plist
JOBS=/Library/h1470-jobs
USER_NAME=u1470
GROUP_A=h1470
GROUP_B=h1470b
SOCK1=/var/run/h1470.sock
SOCK2=/var/run/h1470b.sock
SOCK3=/var/run/h1470acl.sock
RU=$(id -un)
LISTENER_PIDS=""
PID_A=0
PID_B=0
PID_C=0
PIDVAL=0
KPID=""

say() { echo "M1470 $*"; }
run() { echo "+ $*"; "$@"; echo "[rc=$?]"; }

# ---- setup ----------------------------------------------------------------------------------------------------------

PY=/usr/bin/python3
if ! "$PY" -c 'import select, socket' 2>/dev/null; then
    PY=$(command -v python3)
fi

mkdir -p "$W"
cp "$HERE"/*.py "$W"/
chmod 755 "$W"
chmod 644 "$W"/*.py
cd "$W" || exit 1

cleanup() {
    say "cleanup: exact names only"
    sudo launchctl bootout "system/$JOB" 2>/dev/null
    sudo rm -f "$PLIST"
    sudo rm -rf "$JOBS"
    local pid
    for pid in $LISTENER_PIDS; do
        sudo kill "$pid" 2>/dev/null
    done
    sudo rm -f "$SOCK1" "$SOCK2" "$SOCK3" /var/run/h1470.tmp /var/run/h1470r.sock /var/run/h1470s.tmp /var/run/h1470s.sock
    sudo dscl . -delete "/Users/$USER_NAME" 2>/dev/null
    sudo dseditgroup -o delete "$GROUP_A" 2>/dev/null
    sudo dseditgroup -o delete "$GROUP_B" 2>/dev/null
    for pid in $PID_A $PID_B $PID_C; do
        [[ "$pid" -gt 0 ]] && sudo kill "$pid" 2>/dev/null
    done
    sudo rm -rf "$W"
    say "cleanup done"
}
trap cleanup EXIT

say "host: $(sw_vers -productVersion) build $(sw_vers -buildVersion) arch $(uname -m) runner_user=$RU python=$PY $("$PY" --version)"
run id
run sudo -n true

# ---- helpers --------------------------------------------------------------------------------------------------------

start_listener() { # path
    local out
    out=$(sudo "$PY" "$W/listener.py" "$1" </dev/null)
    echo "$out"
    LISTENER_PIDS="$LISTENER_PIDS $(printf '%s' "$out" | sed -n 's/.*listener_pid=\([0-9]*\).*/\1/p')"
}

await_ready() { # label fd -> PIDVAL
    local label=$1 fd=$2 line
    if read -t 120 -r -u "$fd" line; then
        echo "$line"
        PIDVAL=$(printf '%s' "$line" | sed -n 's/.*pid=\([0-9]*\).*/\1/p')
    else
        echo "READY-FAILED label=$label; connector output:"
        cat "$W/$label.out"
        PIDVAL=0
    fi
}

ask() { # label tag path
    local label=$1 tag=$2 path=$3 fd pid line
    case $label in
        a) fd=10; pid=$PID_A ;;
        b) fd=11; pid=$PID_B ;;
        c) fd=12; pid=$PID_C ;;
    esac
    if [[ -z "$pid" || "$pid" -le 0 ]] || ! sudo kill -0 "$pid" 2>/dev/null; then
        echo "RESULT who=$label tag=$tag path=$path result=CONNECTOR-DEAD"
        return
    fi
    echo "connect $path $tag" > "$W/$label.req"
    if read -t 120 -r -u "$fd" line; then
        echo "$line"
    else
        echo "RESULT who=$label tag=$tag path=$path result=NO-ANSWER-120s"
    fi
}

fresh() { # tag path : a fresh process of each kind
    sudo -u "$USER_NAME" "$PY" "$W/conn.py" once "a-fresh(sudo -u)" "$2" "$1"
    sudo su -l "$USER_NAME" -c "$PY $W/conn.py once 'b-fresh(su -l)' $2 $1"
    "$PY" "$W/conn.py" once "c-fresh(runner)" "$2" "$1"
}

# ---- item 1: groups -------------------------------------------------------------------------------------------------

say "=== ITEM 1: group membership and an already-running process ==="
sudo dscl . -create "/Users/$USER_NAME"
sudo dscl . -create "/Users/$USER_NAME" UserShell /bin/bash
sudo dscl . -create "/Users/$USER_NAME" RealName "$USER_NAME"
sudo dscl . -create "/Users/$USER_NAME" UniqueID 1470
sudo dscl . -create "/Users/$USER_NAME" PrimaryGroupID 20
sudo dscl . -create "/Users/$USER_NAME" GeneratedUID "$(uuidgen)"
sudo dscl . -create "/Users/$USER_NAME" NFSHomeDirectory "$W/home"
mkdir -p "$W/home"
sudo chown "$USER_NAME" "$W/home"
run sudo dseditgroup -o create "$GROUP_A"
run sudo dseditgroup -o create "$GROUP_B"
run id "$USER_NAME"
run sudo -u "$USER_NAME" "$PY" -c 'print("u1470 can run python")'

start_listener "$SOCK1"
start_listener "$SOCK2"
sudo chown "root:$GROUP_A" "$SOCK1"
sudo chmod 660 "$SOCK1"
sudo chown "root:$GROUP_B" "$SOCK2"
sudo chmod 660 "$SOCK2"
ls -l "$SOCK1" "$SOCK2"

# Resp fifos are held read-write by this shell on fds 10/11/12 before each connector starts.
for label in a b c; do
    mkfifo "$W/$label.req" "$W/$label.resp"
    chmod 666 "$W/$label.req" "$W/$label.resp"
done
exec 10<>"$W/a.resp"
exec 11<>"$W/b.resp"
exec 12<>"$W/c.resp"

sudo -u "$USER_NAME" "$PY" "$W/conn.py" serve a "$W/a.req" "$W/a.resp" >"$W/a.out" 2>&1 &
await_ready a 10
PID_A=$PIDVAL
sudo su -l "$USER_NAME" -c "$PY $W/conn.py serve b $W/b.req $W/b.resp" >"$W/b.out" 2>&1 &
await_ready b 11
PID_B=$PIDVAL
"$PY" "$W/conn.py" serve c "$W/c.req" "$W/c.resp" >"$W/c.out" 2>&1 &
await_ready c 12
PID_C=$PIDVAL

say "item=1 connectors a=sudo -u, b=su -l (both $USER_NAME, socket $SOCK1), c=runner job shell (socket $SOCK2)"
ask a before-group-change "$SOCK1"
ask b before-group-change "$SOCK1"
ask c before-group-change "$SOCK2"

run sudo dseditgroup -o edit -a "$USER_NAME" -t user "$GROUP_A"
run sudo dseditgroup -o edit -a "$RU" -t user "$GROUP_B"
run dsmemberutil checkmembership -U "$USER_NAME" -G "$GROUP_A"
run dsmemberutil checkmembership -U "$RU" -G "$GROUP_B"
run id "$USER_NAME"
run id "$RU"
say "item=1 running connectors, after dseditgroup, before flushcache"
ask a after-add "$SOCK1"
ask b after-add "$SOCK1"
ask c after-add "$SOCK2"

run sudo dsmemberutil flushcache
say "item=1 running connectors, after flushcache"
ask a after-flushcache "$SOCK1"
ask b after-flushcache "$SOCK1"
ask c after-flushcache "$SOCK2"

say "item=1 control: a fresh process of each kind (a, b on $SOCK1; c-fresh on $SOCK2)"
sudo -u "$USER_NAME" "$PY" "$W/conn.py" once "a-fresh(sudo -u)" "$SOCK1" control
sudo su -l "$USER_NAME" -c "$PY $W/conn.py once 'b-fresh(su -l)' $SOCK1 control"
"$PY" "$W/conn.py" once "c-fresh(runner)" "$SOCK2" control

# ---- item 2: ACL ----------------------------------------------------------------------------------------------------

say "=== ITEM 2: an ACL entry on a root:wheel 0600 socket ==="
start_listener "$SOCK3"
sudo chown root:wheel "$SOCK3"
sudo chmod 600 "$SOCK3"
ls -le "$SOCK3"
ask a acl-before "$SOCK3"
run sudo chmod +a "user:$USER_NAME allow write" "$SOCK3"
ls -le "$SOCK3"
ask a acl-write-running "$SOCK3"
ask b acl-write-running "$SOCK3"
fresh acl-write-fresh "$SOCK3"
run sudo chmod -a "user:$USER_NAME allow write" "$SOCK3"
run sudo chmod +a "user:$USER_NAME allow read,write" "$SOCK3"
ls -le "$SOCK3"
ask a acl-readwrite-running "$SOCK3"
fresh acl-readwrite-fresh "$SOCK3"

# ---- items 3 and 7: rename, kqueue events, peer pid -----------------------------------------------------------------

say "=== ITEMS 3 and 7: rename of a listening socket, folder kqueue, LOCAL_PEERPID ==="
run sudo "$PY" "$W/rename.py"

# ---- items 4 to 6: launchd ------------------------------------------------------------------------------------------

install_job() { # extra plist keys; program arguments...
    local extra=$1 args="" a
    shift
    for a in "$@"; do
        args="$args<string>$a</string>"
    done
    cat > "$W/job.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>$JOB</string>
    <key>ProgramArguments</key>
    <array>$args</array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    $extra
</dict>
</plist>
EOF
    sudo cp "$W/job.plist" "$PLIST"
    sudo chown root:wheel "$PLIST"
    sudo chmod 644 "$PLIST"
    run sudo launchctl bootstrap system "$PLIST"
}

drop_job() {
    sudo launchctl bootout "system/$JOB" 2>/dev/null
    sudo rm -f "$PLIST"
}

write_prog() { # name, body
    printf '%s\n' "$2" | sudo tee "$JOBS/$1" > /dev/null
    sudo chown root:wheel "$JOBS/$1"
    sudo chmod 755 "$JOBS/$1"
}

kick() {
    local out rc
    echo "--- launchctl kickstart -p system/$JOB"
    out=$(sudo launchctl kickstart -p "system/$JOB" 2>"$W/kick.err")
    rc=$?
    echo "[kickstart stdout, raw]"
    printf '%s\n' "$out"
    echo "[end stdout]"
    echo "[kickstart stderr, raw]"
    cat "$W/kick.err"
    echo "[end stderr] rc=$rc"
    KPID=$(printf '%s' "$out" | grep -Eo '[0-9]+' | head -1)
}

show_job() {
    echo "--- launchctl print system/$JOB (first 45 lines)"
    sudo launchctl print "system/$JOB" 2>&1 | sed -n 1,45p
}

sudo mkdir -p "$JOBS"
sudo chown root:wheel "$JOBS"
sudo chmod 755 "$JOBS"

say "=== ITEM 4a: a job whose program exits 1 at once ==="
write_prog exit1.sh '#!/bin/bash
exit 1'
install_job "" "$JOBS/exit1.sh"
kick
kick
kick
if [[ -n "$KPID" ]]; then
    run sudo "$PY" "$W/procwatch.py" "$KPID" "true"
fi
show_job
drop_job

say "=== ITEM 4b: a job whose program sleeps forever ==="
write_prog sleeper.sh '#!/bin/bash
exec /bin/sleep 100000'
install_job "" "$JOBS/sleeper.sh"
kick
FIRST=$KPID
kick
say "item=4b second kickstart pid=$KPID first pid=$FIRST same=$([[ "$KPID" == "$FIRST" ]] && echo yes || echo no)"
run ps -p "$FIRST" -o pid,ppid,stat,command
show_job
if [[ -n "$FIRST" ]]; then
    say "item=4b NOTE_EXIT watcher is root, not the parent (launchd); the command SIGKILLs the job's process"
    run sudo "$PY" "$W/procwatch.py" "$FIRST" "kill -9 $FIRST"
fi
kick
say "item=4b kickstart after the kill: pid=$KPID (old pid $FIRST)"
drop_job

say "=== ITEM 5: a program launchd cannot run ==="
write_prog noexec.sh '#!/bin/bash
exit 0'
sudo chmod 000 "$JOBS/noexec.sh"
ls -l "$JOBS/noexec.sh"
install_job "" "$JOBS/noexec.sh"
kick
kick
if [[ -n "$KPID" ]]; then
    run ps -p "$KPID" -o pid,ppid,stat,command
fi
show_job
drop_job
say "=== ITEM 5b: a program path that does not exist ==="
install_job "" "$JOBS/does-not-exist"
kick
show_job
drop_job

say "=== ITEM 6: bootout and process exit ==="
mkfifo "$W/job6.fifo"
chmod 666 "$W/job6.fifo"
: > "$W/job6.log"
chmod 666 "$W/job6.log"
write_prog trap.sh "#!/bin/bash
trap 'echo \"SIGTERM received\" >> $W/job6.log' TERM
cat $W/job6.fifo > /dev/null &
cpid=\$!
while kill -0 \"\$cpid\" 2>/dev/null; do wait \"\$cpid\"; done
echo \"released\" >> $W/job6.log
exit 0"
cat > "$W/job6-after.sh" <<'EOF'
#!/bin/bash
# $1 = pid of the job's process, $2 = job name, $3 = workdir. Runs as root inside procwatch.py.
t0=$(date +%s)
launchctl bootout "system/$2"
echo "bootout rc=$? took $(( $(date +%s) - t0 )) s"
echo "process after bootout returned:"
ps -p "$1" -o pid,ppid,stat,command
echo "[job6.log after bootout]"
cat "$3/job6.log"
exec 7<>"$3/job6.fifo"
echo go >&7
exec 7>&-
echo "released the process via the fifo"
EOF
chmod 755 "$W/job6-after.sh"
install_job "<key>ExitTimeOut</key><integer>5</integer>" "$JOBS/trap.sh"
kick
if [[ -n "$KPID" ]]; then
    PID6=$KPID
    run sudo "$PY" "$W/procwatch.py" "$PID6" "bash $W/job6-after.sh $PID6 $JOB $W"
    echo "process after release:"
    ps -p "$PID6" -o pid,ppid,stat,command
    echo "[job6.log at the end]"
    cat "$W/job6.log"
fi
show_job
drop_job

say "all items done"
