#!/bin/bash
# A long-lived process of one user: runs each command line read from $1, answers on $2. Its credentials
# (and supplementary groups) are fixed when it starts, like an app that was running before a group change.
while true; do
    cmd=$(cat "$1")
    out=$(/bin/bash -c "$cmd" 2>&1)
    rc=$?
    printf '%s [rc=%s]\n' "$(printf '%s' "$out" | tr '\n' '|')" "$rc" > "$2"
done
