#!/bin/bash
# The rest of the Intel run, one VM at a time, so that it survives the
# session that started it:
#
#   probe/vm/pipeline.sh <step>...
#
# Steps (each is one of the scripts here, with the labels the matrix uses):
#   probe:<vm>:<label>         probe/run.sh vm:<vm> <label>  (fresh system)
#   used:<vm>:<label>          NUDGE=1 probe/run.sh vm:<vm> <label>
#   install:<vm>               install.sh then finish-install.sh
#   finish:<vm>[:now]          finish-install.sh only; :now when the system is already at Setup Assistant
#   snapshot:<vm>:<name>       vm.sh snapshot
#
#   probe/vm/pipeline.sh probe:macos14:14-intel used:macos14:14-intel-used snapshot:macos14:baseline \
#       used:macos13:13-intel-used install:macos15 probe:macos15:15-intel ...
#
# Progress goes to var/probe/pipeline.log; a failed step stops the run.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$(dirname "$here")")
log=$root/var/probe/pipeline.log
mkdir -p "$(dirname "$log")"
say() { echo "pipeline: $(date '+%m-%d %H:%M:%S') $*" | tee -a "$log" >&2; }

for step in "$@"; do
    IFS=: read -r kind vm label <<<"$step"
    say "start $step"
    case $kind in
        probe)    (cd "$root" && probe/run.sh "vm:$vm" "$label") >>"$log" 2>&1 ;;
        used)     (cd "$root" && NUDGE=1 probe/run.sh "vm:$vm" "$label") >>"$log" 2>&1 ;;
        install)  "$here/install.sh" "$vm" >>"$log" 2>&1 && "$here/finish-install.sh" "$vm" >>"$log" 2>&1 ;;
        finish)   "$here/finish-install.sh" "$vm" ${label:+"$label"} >>"$log" 2>&1 ;;
        snapshot) "$here/vm.sh" "$vm" snapshot "$label" >>"$log" 2>&1 ;;
        *) say "unknown step $step"; exit 2 ;;
    esac
    status=$?
    if (( status != 0 )); then
        say "FAILED $step (exit $status); stopping"
        exit "$status"
    fi
    say "done $step"
done
say "all steps done"
