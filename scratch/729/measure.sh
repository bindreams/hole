#!/usr/bin/env bash
# #729 macOS measurement driver (plan-729, Task 0, items 1-3; 5 only as a load-time proxy, no reboot).
# Run as the runner user; privileged commands use sudo. Not hardened with `set -e`: every check prints its raw
# output and the script goes on. Waits on launchd (an external event that may never come) carry a bound that is
# reported, never read as a result on its own: every job start and every driver action lands in one journal,
# printed at the end, which is the record a negative result is read from.
set -u
exec 2>&1

HERE=$(cd "$(dirname "$0")" && pwd)
W=/private/tmp/h729
JOB=com.hole.m729
PLIST=/Library/LaunchDaemons/com.hole.m729.plist
JOBS=/Library/h729-jobs
BASE=/var/db/h729
REQ=/var/db/h729/requests
MARKER=/var/db/h729/boot-start
GROUP=h729
USERS="u729a u729b u729c u729d u729n"
RU=$(id -un)
AGENT_PIDS=""
BOUND=180

say() { echo "M729 $*"; }
run() { echo "+ $*"; "$@"; echo "[rc=$?]"; }
ev() { say "EVENT $*"; printf '%s EVENT %s\n' "$(date -u +%H:%M:%S)" "$*" >> "$W/journal"; }

cleanup() {
    say "=== JOURNAL (every job start and every driver event, in order) ==="
    cat "$W/journal"
    say "cleanup: exact names only"
    sudo launchctl bootout "system/$JOB" 2>/dev/null
    sudo rm -f /Library/LaunchDaemons/com.hole.m729.plist
    if [[ -f "$W/cat.pid" ]]; then
        sudo kill "$(cat "$W/cat.pid")" 2>/dev/null
    fi
    local pid
    for pid in $AGENT_PIDS; do
        sudo kill "$pid" 2>/dev/null
    done
    sudo rm -rf /var/db/h729 /Library/h729-jobs
    local u
    for u in $USERS; do
        sudo dscl . -delete "/Users/$u" 2>/dev/null
    done
    sudo dseditgroup -o delete "$GROUP" 2>/dev/null
    sudo rm -rf /private/tmp/h729
    say "cleanup done"
}
trap cleanup EXIT

say "bash ${BASH_VERSION}; host: $(sw_vers -productVersion) build $(sw_vers -buildVersion) arch $(uname -m) runner_user=$RU"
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
        | grep -E '^\s*(state|pid|runs|last exit code|last terminating signal|job state|spawn type|properties) =' \
        | sed 's/^/    /'
}

# A start (or a SIGTERM note) from the job, or the bound expiring. Prints RESULT.
await_ev() { # label
    local line
    if read -t "$BOUND" -r -u 10 line; then
        say "RESULT $1: job says '$line'"
    else
        say "RESULT $1: no word from the job within ${BOUND}s"
    fi
    show_job "$1"
}

# Immediate read of launchd's state; the journal at the end shows whether a start came later.
idle_check() { # label
    say "RESULT $1: immediate state read (see the journal for any later start)"
    show_job "$1"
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
    sudo dscl . -create "/Users/$1"
    sudo dscl . -create "/Users/$1" UserShell /bin/bash
    sudo dscl . -create "/Users/$1" RealName "$1"
    sudo dscl . -create "/Users/$1" UniqueID "$2"
    sudo dscl . -create "/Users/$1" PrimaryGroupID 20
    sudo dscl . -create "/Users/$1" GeneratedUID "$(uuidgen)"
    sudo dscl . -create "/Users/$1" NFSHomeDirectory "$W/home-$1"
    mkdir -p "$W/home-$1"
    sudo chown "$1" "$W/home-$1"
}

as() { # user command
    local u=$1
    shift
    echo "+ [$u] $*"
    sudo -u "$u" /bin/bash -c "$*"
    echo "[rc=$?]"
}

start_agent() { # name user how(sudo|su)
    local name=$1 u=$2 how=$3
    mkfifo "$W/$name.req" "$W/$name.resp"
    chmod 666 "$W/$name.req" "$W/$name.resp"
    case $how in
        sudo) sudo -u "$u" /bin/bash "$W/agent.sh" "$W/$name.req" "$W/$name.resp" > /dev/null 2>&1 & ;;
        su) sudo su -l "$u" -c "/bin/bash $W/agent.sh $W/$name.req $W/$name.resp" > /dev/null 2>&1 & ;;
    esac
    AGENT_PIDS="$AGENT_PIDS $!"
    eval "AGENT_$name=$!"
    echo "agent $name ($how $u) wrapper pid $!"
}

ask() { # agent command (agent c answers on fd 11, d on fd 12; fixed fds keep this bash 3.2-safe)
    local fd line
    case $1 in
        c) fd=11 ;;
        d) fd=12 ;;
    esac
    echo "+ [agent $1] $2"
    local wrapper
    eval "wrapper=\$AGENT_$1"
    if ! sudo kill -0 "$wrapper" 2>/dev/null; then
        echo "    AGENT-DEAD (wrapper pid $wrapper)"
        return
    fi
    echo "$2" > "$W/$1.req"
    if read -t 60 -r -u "$fd" line; then
        echo "    $line"
    else
        echo "    NO-ANSWER-60s"
    fi
}

# ---- setup ----------------------------------------------------------------------------------------------------------

cp "$HERE/agent.sh" "$W/agent.sh"
chmod 755 "$W/agent.sh"
make_user u729a 7291
make_user u729b 7292
make_user u729c 7293
make_user u729d 7294
make_user u729n 7295
run sudo dseditgroup -o create "$GROUP"
run sudo dseditgroup -o edit -a u729a -t user "$GROUP"
run sudo dseditgroup -o edit -a u729b -t user "$GROUP"
run sudo dsmemberutil flushcache
for u in $USERS; do
    run id "$u"
done

sudo mkdir -p "$REQ"
sudo chown root:wheel "$BASE"
sudo chmod 755 "$BASE"
sudo chown "root:$GROUP" "$REQ"
sudo chmod 1730 "$REQ"
ls -ld "$BASE" "$REQ"

# Agents of u729c (sudo -u) and u729d (su -l) start before they join the group.
start_agent c u729c sudo
exec 11<>"$W/c.resp"
start_agent d u729d su
exec 12<>"$W/d.resp"
ask c 'id; echo started'
ask d 'id; echo started'

# ---- item 3: the request folder's permissions ----------------------------------------------------------------------

say "=== ITEM 3: folder root:$GROUP 1730 ==="
as u729a "set -o noclobber; echo start > $REQ/start-a"
as u729a "ls -la $REQ"
as u729a "cat $REQ/start-a"
as u729a "test -e $REQ/start-a && echo own-file-visible-by-name"
as u729b "set -o noclobber; echo start > $REQ/start-b"
as u729b "ls $REQ"
as u729b "cat $REQ/start-a"
as u729b "test -e $REQ/start-a && echo other-file-visible-by-name"
as u729b "rm -f $REQ/start-a"
as u729b "mv $REQ/start-a $REQ/moved-b"
as u729b "echo exit > $REQ/start-a"
as u729b "set -o noclobber; echo exit > $REQ/start-a"
as u729b "ln -s /etc/hosts $REQ/sym-b && ls -l $REQ/sym-b"
as u729b "echo mine > $W/home-u729b/own.txt; ln $W/home-u729b/own.txt $REQ/hard-b && echo hardlink-made"
as u729b "mkdir $REQ/sub-b && echo subdir-made"
as u729b "rm -f $REQ/start-b && echo own-file-removed"
as u729n "set -o noclobber; echo start > $REQ/start-n"
echo "--- root view"
sudo ls -la "$REQ"
echo "--- members who joined after their process started"
run sudo dseditgroup -o edit -a u729c -t user "$GROUP"
run sudo dseditgroup -o edit -a u729d -t user "$GROUP"
run dsmemberutil checkmembership -U u729c -G "$GROUP"
ask c "id -G; set -o noclobber; echo start > $REQ/start-c-old"
ask d "id -G; set -o noclobber; echo start > $REQ/start-d-old"
run sudo dsmemberutil flushcache
ask c "id -G; set -o noclobber; echo start > $REQ/start-c-old2"
ask d "id -G; set -o noclobber; echo start > $REQ/start-d-old2"
as u729c "id -G; set -o noclobber; echo start > $REQ/start-c-fresh"
echo "--- root view, then clear"
sudo ls -la "$REQ"
sudo /bin/bash -c 'rm -rf /var/db/h729/requests/* /var/db/h729/requests/.[!.]*'
sudo ls -la "$REQ"

# ---- the job --------------------------------------------------------------------------------------------------------

sudo mkdir -p "$JOBS"
sudo cp "$HERE/job.sh" "$JOBS/job.sh"
sudo chown -R root:wheel "$JOBS"
sudo chmod 755 "$JOBS" "$JOBS/job.sh"

cat > "$W/job.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>$JOB</string>
    <key>ProgramArguments</key>
    <array><string>/bin/bash</string><string>$JOBS/job.sh</string></array>
    <key>RunAtLoad</key>
    <false/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
        <key>PathState</key>
        <dict>
            <key>$MARKER</key>
            <true/>
        </dict>
    </dict>
    <key>QueueDirectories</key>
    <array><string>$REQ</string></array>
</dict>
</plist>
PLIST
sudo cp "$W/job.plist" "$PLIST"
sudo chown root:wheel "$PLIST"
sudo chmod 644 "$PLIST"
cat "$PLIST"
run plutil -lint "$PLIST"

load() { # label
    ev "bootstrap ($1)"
    run sudo launchctl bootstrap system "$PLIST"
}
unload() {
    ev "bootout"
    run sudo launchctl bootout "system/$JOB"
}
member_request() { # name
    ev "u729a writes request $1"
    as u729a "set -o noclobber; echo x > $REQ/$1"
}

# ---- item 1: PathState and SuccessfulExit ---------------------------------------------------------------------------

say "=== ITEM 1 ==="
load "1a: marker absent, folder empty"
idle_check "1a bootstrap, marker absent, folder empty (expect not started)"
ev "1b: create marker"
sudo touch "$MARKER"
await_ev "1b marker created (expect start)"
send exit0
await_ev "1c exit 0 with marker present (expect relaunch)"
ev "1d: remove marker"
sudo rm -f /var/db/h729/boot-start
send exit1
await_ev "1d exit 1 with marker absent (expect relaunch)"
send exit0
idle_check "1e exit 0 with marker absent, folder empty (expect no relaunch)"

ev "1f: kickstart -p an idle on-demand job"
run sudo launchctl kickstart -p "system/$JOB"
await_ev "1f kickstart -p (expect start)"
send die-term
await_ev "1g killed by SIGTERM (default action), marker absent (relaunch?)"
send exit0
idle_check "1g' exit 0 after the SIGTERM relaunch"

# ---- item 2: QueueDirectories ----------------------------------------------------------------------------------------

say "=== ITEM 2 ==="
member_request start-2a
await_ev "2a member file while not running (expect start)"
send drain-exit0
idle_check "2a' drained then exit 0 (expect no relaunch)"

member_request start-2b
await_ev "2b member file (expect start)"
send exit0
await_ev "2b' exit 0 WITHOUT draining (relaunch while the folder is not empty?)"
send drain-exit0
idle_check "2b'' drained then exit 0"

member_request start-2c
await_ev "2c start"
send drain
await_ev "2c drained (job stays)"
member_request start-2c-late
send exit0
await_ev "2c' a file arrived after the drain, then exit 0 (relaunch?)"
send drain-exit0
idle_check "2c'' drained then exit 0"

ev "2d: kickstart -p, then launchctl kill SIGTERM (the cutover's stop), file arrives while exiting"
run sudo launchctl kickstart -p "system/$JOB"
await_ev "2d start"
ev "launchctl kill SIGTERM"
run sudo launchctl kill SIGTERM "system/$JOB"
await_ev "2d SIGTERM delivered (job traps it)"
member_request start-2d
send exit0
await_ev "2d' exit 0 after SIGTERM with a file pending (relaunch?)"
send drain-exit0
idle_check "2d'' drained then exit 0"

ev "2e: SIGTERM, NO file, exit 0 (the cutover with today's swap and the new plist)"
run sudo launchctl kickstart -p "system/$JOB"
await_ev "2e start"
run sudo launchctl kill SIGTERM "system/$JOB"
await_ev "2e SIGTERM delivered"
ev "kickstart (no -k) while the job runs"
run sudo launchctl kickstart "system/$JOB"
send exit0
idle_check "2e' exit 0 after SIGTERM, folder empty, kickstart issued while running (relaunch?)"

ev "2f: a symlink is the only entry"
as u729b "ln -s /etc/hosts $REQ/sym-2f"
await_ev "2f symlink entry (start?)"
send drain-exit0
idle_check "2f' drained then exit 0"

# ---- item 5 proxy: load-time evaluation (NOT a reboot) --------------------------------------------------------------

say "=== ITEM 5 PROXY: bootstrap with state already present (stands in for a boot; not a reboot) ==="
unload
sudo touch "$MARKER"
load "5a: marker present at load"
await_ev "5a load with marker present (start?)"
send unmark-exit0
idle_check "5a' marker removed, exit 0"
unload
member_request start-5b
load "5b: folder non-empty at load"
await_ev "5b load with a pending request (start?)"
send drain-exit0
idle_check "5b' drained then exit 0"

# ---- item 4 note ----------------------------------------------------------------------------------------------------

say "=== ITEM 4: /var/run at boot: not measurable here (no reboot on a hosted runner). What exists now: ==="
run ls -ld /var/run /private/var/run
run mount

ev "end"
unload
say "all items done"
