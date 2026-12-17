#!/usr/bin/env bash
# #729 Task 0b macOS measurement driver (plan-729-r2, items 1-4): launchd Sockets with SockPathGroup, socket
# activation on exit, LOCAL_PEERPID + NOTE_EXIT as a member, and Sockets with PathState/SuccessfulExit.
# Not hardened with `set -e`: every check prints its raw output and the script goes on. Waits on launchd carry a
# bound that is reported, never read as a result on its own; the journal printed at the end records every job
# start and every driver event in order, and a negative result is read from it.
set -u
exec 2>&1

HERE=$(cd "$(dirname "$0")" && pwd)
W=/private/tmp/h729b
JOB=com.hole.m729b
PLIST=/Library/LaunchDaemons/com.hole.m729b.plist
JOBS=/Library/h729b-jobs
BASE=/var/db/h729b
MARKER=/var/db/h729b/boot-start
SOCK=/var/run/h729.sock
GROUP=h729
USERS="u729a u729n"
BOUND=180
CLIENT_PIDS=""

say() { echo "M729B $*"; }
run() {
    echo "+ $*"
    "$@"
    echo "[rc=$?]"
}
ev() {
    say "EVENT $*"
    printf '%s EVENT %s\n' "$(date -u +%H:%M:%S)" "$*" >> "$W/journal"
}

cleanup() {
    say "=== JOURNAL (every job start and every driver event, in order) ==="
    cat "$W/journal"
    say "cleanup: exact names only"
    sudo launchctl bootout "system/$JOB" 2>/dev/null
    echo "socket after bootout:"
    ls -l "$SOCK" 2>&1
    sudo rm -f "$PLIST" "$SOCK"
    local pid
    for pid in $CLIENT_PIDS; do
        sudo kill "$pid" 2>/dev/null
    done
    sudo rm -rf "$BASE" "$JOBS"
    local u
    for u in $USERS; do
        sudo dscl . -delete "/Users/$u" 2>/dev/null
    done
    sudo dseditgroup -o delete "$GROUP" 2>/dev/null
    sudo rm -rf "$W"
    say "cleanup done"
}
trap cleanup EXIT

say "bash ${BASH_VERSION}; host: $(sw_vers -productVersion) build $(sw_vers -buildVersion) arch $(uname -m) runner_user=$(id -un)"
run sudo -n true

mkdir -p "$W"
chmod 755 "$W"
: > "$W/journal"
chmod 666 "$W/journal"
mkfifo "$W/ev.fifo" "$W/cmd.fifo"
chmod 666 "$W/ev.fifo" "$W/cmd.fifo"
exec 10<>"$W/ev.fifo"

# ---- helpers --------------------------------------------------------------------------------------------------------

show_job() { # label
    echo "--- [$1] launchctl print system/$JOB (state lines)"
    sudo launchctl print "system/$JOB" 2>&1 \
        | grep -E '^\s*(state|pid|runs|last exit code|last terminating signal|job state|spawn type) =' \
        | sed 's/^/    /'
}

# The next line from the job or a client, or the bound expiring. Prints RESULT.
await_ev() { # label
    local line
    if read -t "$BOUND" -r -u 10 line; then
        say "RESULT $1: '$line'"
    else
        say "RESULT $1: nothing within ${BOUND}s"
    fi
    show_job "$1"
}

# Immediate read of launchd's state; the journal at the end shows whether a start came later.
idle_check() { # label
    say "RESULT $1: immediate state read (see the journal for any later start)"
    show_job "$1"
}

# No client connects here. A start line in the window is a start nobody asked for (its pending= is 0); the state is
# printed before and after. The window is a measurement bound (ThrottleInterval is 1 s), not synchronisation.
QUIET_S=6
quiet_check() { # label
    show_job "$1 (immediately)"
    local line
    if read -t "$QUIET_S" -r -u 10 line; then
        say "RESULT $1: UNPROMPTED EVENT within ${QUIET_S}s: '$line'"
    else
        say "RESULT $1: no start line within ${QUIET_S}s, no client connecting"
    fi
    show_job "$1 (after ${QUIET_S}s)"
}

send() { # command; skipped when launchd says the job is not running, so a missing start cannot block the run
    if ! sudo launchctl print "system/$JOB" 2>/dev/null | grep -qE '^\s*state = running'; then
        ev "SKIPPED send $1: the job is not running"
        return
    fi
    ev "send $1"
    echo "$1" > "$W/cmd.fifo"
}

make_user() { # name uid
    run sudo dscl . -create "/Users/$1"
    run sudo dscl . -create "/Users/$1" UserShell /bin/bash
    run sudo dscl . -create "/Users/$1" RealName "$1"
    run sudo dscl . -create "/Users/$1" UniqueID "$2"
    run sudo dscl . -create "/Users/$1" PrimaryGroupID 20
    run sudo dscl . -create "/Users/$1" GeneratedUID "$(uuidgen)"
    run sudo dscl . -create "/Users/$1" NFSHomeDirectory "$W/home-$1"
    mkdir -p "$W/home-$1"
    sudo chown "$1" "$W/home-$1"
}

# A client as a user, in the background; its output goes to $W/client-<tag>.out.
client_bg() { # tag user msg mode
    ev "client $1 ($2, $4) connects"
    sudo -u "$2" "$W/h729" client "$SOCK" "$3" "$4" > "$W/client-$1.out" 2>&1 &
    CLIENT_PIDS="$CLIENT_PIDS $!"
    echo "$!" > "$W/client-$1.pid"
}

client_done() { # tag: waits for the client process to end (each client bounds its own waits), prints its output
    local pid
    pid=$(cat "$W/client-$1.pid")
    wait "$pid"
    echo "--- client $1 exit=$? output:"
    sed 's/^/    /' "$W/client-$1.out"
}

load() { # label plist
    ev "bootstrap ($1)"
    sudo cp "$2" "$PLIST"
    sudo chown root:wheel "$PLIST"
    sudo chmod 644 "$PLIST"
    cat "$PLIST"
    run plutil -lint "$PLIST"
    run sudo launchctl bootstrap system "$PLIST"
}

unload() {
    ev "bootout"
    run sudo launchctl bootout "system/$JOB"
}

show_socket() {
    echo "--- socket"
    ls -l "$SOCK" 2>&1
    stat -f 'owner=%Su(%u) group=%Sg(%g) mode=%Sp (%Lp) type=%HT' "$SOCK" 2>&1
}

# A start by a member's connect, then the job accepts it and replies.
start_by_member() { # tag
    client_bg "$1" u729a "$1" reply
    await_ev "$1: member connect starts the job"
    send accept
    await_ev "$1: job accepted"
    client_done "$1"
}

# ---- setup ----------------------------------------------------------------------------------------------------------

make_user u729a 7291
make_user u729n 7295
run sudo dseditgroup -o create "$GROUP"
run sudo dseditgroup -o edit -a u729a -t user "$GROUP"
run sudo dsmemberutil flushcache
GID=$(dscl . -read "/Groups/$GROUP" PrimaryGroupID | awk '{print $2}')
say "group $GROUP gid=$GID"
for u in $USERS; do
    run id "$u"
done

run cc -Wall -Wno-deprecated-declarations -o "$W/h729" "$HERE/h729.c"
chmod 755 "$W/h729"
sudo mkdir -p "$JOBS" "$BASE"
sudo cp "$W/h729" "$JOBS/h729"
sudo chown -R root:wheel "$JOBS" "$BASE"
sudo chmod 755 "$JOBS" "$JOBS/h729" "$BASE"

# SockPathMode is a plist integer: 432 decimal = 0660 octal.
sockets_xml() {
    cat << XML
    <key>Sockets</key>
    <dict>
        <key>Listeners</key>
        <dict>
            <key>SockPathName</key>
            <string>$SOCK</string>
            <key>SockPathMode</key>
            <integer>432</integer>
            <key>SockPathOwner</key>
            <integer>0</integer>
            <key>SockPathGroup</key>
            <integer>$GID</integer>
        </dict>
    </dict>
XML
}

write_plist() { # file extra-xml
    cat > "$1" << XML
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>$JOB</string>
    <key>ProgramArguments</key>
    <array><string>$JOBS/h729</string><string>job</string></array>
    <key>RunAtLoad</key>
    <false/>
    <key>ThrottleInterval</key>
    <integer>1</integer>
$(sockets_xml)
$2
</dict>
</plist>
XML
}

write_plist "$W/a.plist" ""
write_plist "$W/b.plist" "    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
        <key>PathState</key>
        <dict>
            <key>$MARKER</key>
            <true/>
        </dict>
    </dict>"

# ---- bootstrap (item 1 already measured) -----------------------------------------------------------------------------

# Item 1 (group, mode, non-member EACCES, start by a member, launch_activate_socket) was measured in run 50112586104;
# only the bootstrap and the socket remain. Item 2a is measured again with a quiet window: there it was one immediate
# read, and launchd's 10 s throttle hid a spontaneous relaunch.
say "=== BOOTSTRAP: plist A (item 1 already measured) ==="
load "1: plist A" "$W/a.plist"
show_socket

# ---- item 2: exit 0 with and without a connection pending -----------------------------------------------------------

say "=== ITEM 2 (plist A) ==="
start_by_member 2a-start
send exit0
await_ev "2a exit 0, nothing pending: the job's exit line"
quiet_check "2a' after exit 0 with nothing pending (expect no relaunch)"

start_by_member 2b-start
client_bg 2b u729a 2b-pending reply
ev "client 2b connected; the job does not accept it"
send poll
await_ev "2b poll (expect pending=1)"
send exit0
await_ev "2b exit 0 with a connection pending: the job's exit line"
await_ev "2b' relaunch? (a start line means yes)"
send accept
await_ev "2b'' does the new process get the pending connection (got=2b-pending)?"
client_done 2b

# ---- item 3: LOCAL_PEERPID and NOTE_EXIT as a member ----------------------------------------------------------------

say "=== ITEM 3 (plist A, job running) ==="
client_bg 3 u729a 3-watch watch
send accept
await_ev "3 job accepted"
await_ev "3 client registered NOTE_EXIT"
send exit0
await_ev "3 the job's exit line"
client_done 3
idle_check "3' after exit 0 (the watcher's connection was closed by the exit)"

# ---- item 4: Sockets with PathState and SuccessfulExit false --------------------------------------------------------

say "=== ITEM 4: plist B = A + KeepAlive {SuccessfulExit false, PathState {$MARKER true}} ==="
unload
load "4: plist B" "$W/b.plist"
show_socket
idle_check "4a bootstrap, marker absent (expect not running)"

start_by_member 4b-start
send exit0
await_ev "4b exit 0, marker absent, nothing pending: the job's exit line"
quiet_check "4b' clean exit, marker absent, nothing pending (expect stopped)"

ev "4c: create marker while idle"
sudo touch "$MARKER"
await_ev "4c marker created while idle (start?)"
send exit0
await_ev "4c' exit 0 with marker present: the job's exit line"
await_ev "4c'' relaunch with marker present? (a start line means yes)"
ev "4d: remove marker"
sudo rm -f "$MARKER"
send exit1
await_ev "4d exit 1, marker absent: the job's exit line"
await_ev "4d' relaunch after a non-zero exit? (a start line means yes)"
send exit0
await_ev "4d'' exit 0: the job's exit line"
quiet_check "4d''' clean exit, marker absent (expect stopped)"

start_by_member 4e-start
client_bg 4e u729a 4e-pending reply
ev "client 4e connected; the job does not accept it"
send poll
await_ev "4e poll (expect pending=1)"
send exit0
await_ev "4e exit 0, marker absent, a connection pending: the job's exit line"
await_ev "4e' relaunch? (a start line means yes)"
send accept
await_ev "4e'' new process gets the pending connection?"
client_done 4e
send exit0
await_ev "4e''' exit 0"
idle_check "4e'''' end"

ev "end"
unload
say "all items done"
