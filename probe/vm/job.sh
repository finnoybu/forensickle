#!/bin/bash
# One job in a Fusion VM, through its disk: queues a script for the VM's
# boot daemon, boots the VM, waits for the job to finish, and brings the
# result back. No network, no console.
#
#   probe/vm/job.sh <vm> <output folder> <result file> <script> [files...]
#   probe/vm/job.sh macos13 var/probe/13-intel listing.tgz probe/listing.zsh
#
# The script runs as root, with the files beside it in
# /private/var/db/probe/ (named there by their base names), and its
# standard output becomes <result file>. The daemon then powers the VM
# off; a guest that panics on the way down comes back up instead, so the
# disk is also watched for the job's completion marker and the VM stopped
# by hand once it is there. Afterwards <output folder> holds the result,
# job.log (the script's standard error) and job.done (the job line).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
vm=${1:?vm name}
out=${2:?output folder}
result=${3:?result file name}
script=${4:?script}
shift 4
vm_sh="$here/vm.sh"
provision="$here/provision.sh"
mkdir -p "$out"

job=$(mktemp /tmp/probe-job.XXXXXX)
files=("$script") args=()
for f in "$@"; do files+=("$f"); args+=("/private/var/db/probe/$(basename "$f")"); done
printf '/bin/zsh /private/var/db/probe/%s %s > /private/var/db/probe/%s\n' \
    "$(basename "$script")" "${args[*]:-}" "$result" >"$job"
"$provision" "$vm" job "$job" "${files[@]}"
rm -f "$job" "$out/$result" "$out/job.log" "$out/job.done"

"$vm_sh" "$vm" start >/dev/null
waited=0
while (( waited < 2400 )); do
    sleep 30; waited=$(( waited + 30 ))
    if [[ $("$vm_sh" "$vm" status) == stopped ]]; then
        echo "job: the VM powered off after ${waited}s" >&2; break
    fi
    if (( waited % 60 == 0 )) && [[ $("$provision" "$vm" peek job.done 2>/dev/null) == yes ]]; then
        echo "job: done, but the VM is still up after ${waited}s; stopping it" >&2
        sleep 20
        "$vm_sh" "$vm" kill >/dev/null 2>&1 || true
        sleep 5
        break
    fi
done
if [[ $("$vm_sh" "$vm" status) == running ]]; then
    echo "job: the VM is still running after ${waited}s; stopping it" >&2
    "$vm_sh" "$vm" kill >/dev/null 2>&1 || true
    sleep 5
fi

# job.done is the proof the job ran; the result may be empty by nature
# (nudge.zsh says everything on its standard error, which is job.log).
for tries in $(seq 1 6); do
    "$provision" "$vm" fetch "$out" job.done job.log "$result" 2>/dev/null
    [[ -s $out/job.done ]] && break
    echo "job: the results are not visible yet, waiting" >&2
    sleep 15
done
[[ -s $out/job.done ]] || { echo "job: the VM never ran the job" >&2; exit 1; }
[[ -s $out/$result ]] || echo "job: $result is empty; job.log has what the script said" >&2
# Each job's log kept under the result's name, since job.log is replaced by the next job.
cp "$out/job.log" "$out/${result%.*}.log" 2>/dev/null || true
echo "$out/$result"
