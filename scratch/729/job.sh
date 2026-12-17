#!/bin/bash
# The launchd job under test (runs as root). Journals each start, then obeys one command at a time from cmd.fifo.
W=/private/tmp/h729
REQ=/var/db/h729/requests
MARKER=/var/db/h729/boot-start

log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*" >> "$W/journal"; }

on_term() {
    log "JOB pid=$$ got SIGTERM (trapped; waits for a command)"
    echo "term $$" > "$W/ev.fifo"
}

marker_state() { if [[ -e "$MARKER" ]]; then echo present; else echo absent; fi; }

log "JOB start pid=$$ ppid=$PPID marker=$(marker_state) requests=[$(ls -A "$REQ" | tr '\n' ' ')]"
echo "started $$" > "$W/ev.fifo"
trap on_term TERM

while true; do
    cat "$W/cmd.fifo" > "$W/cmd.cur" &
    cpid=$!
    echo "$cpid" > "$W/cat.pid"
    while kill -0 "$cpid" 2>/dev/null; do
        wait "$cpid"
    done
    cmd=$(cat "$W/cmd.cur")
    log "JOB pid=$$ cmd=$cmd marker=$(marker_state) requests=[$(ls -A "$REQ" | tr '\n' ' ')]"
    case $cmd in
        exit0)
            log "JOB pid=$$ exit 0"
            exit 0
            ;;
        exit1)
            log "JOB pid=$$ exit 1"
            exit 1
            ;;
        drain)
            rm -f /var/db/h729/requests/* /var/db/h729/requests/.[!.]*
            log "JOB pid=$$ drained, stays"
            echo "drained $$" > "$W/ev.fifo"
            ;;
        drain-exit0)
            rm -f /var/db/h729/requests/* /var/db/h729/requests/.[!.]*
            log "JOB pid=$$ drained, exit 0"
            exit 0
            ;;
        unmark-exit0)
            rm -f "$MARKER"
            log "JOB pid=$$ removed marker, exit 0"
            exit 0
            ;;
        die-term)
            trap - TERM
            log "JOB pid=$$ kill -TERM self, default action"
            kill -TERM $$
            ;;
        *)
            log "JOB pid=$$ unknown command"
            ;;
    esac
done
