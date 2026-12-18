# Sourced through BASH_ENV by every non-interactive bash in the windows/arm64 tooling tests (#1156).
# Traces each process to its own file, never to stderr, which the tests read.
exec {subrepo_trace_fd}>>"$SUBREPO_TRACE_DIR/bash-$$.log"
printf 'pid=%s ppid=%s pwd=%s argv0=%s args=%s\n' "$$" "$PPID" "$PWD" "$0" "$*" >&"$subrepo_trace_fd"
BASH_XTRACEFD=$subrepo_trace_fd
set -x
