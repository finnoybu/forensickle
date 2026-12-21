#!/bin/bash
# Probes one Mac over SSH and rebuilds the matrix of every Mac probed so far.
#
#   probe/run.sh <ssh host> <label>        e.g. probe/run.sh ventura-vm 13-intel
#   probe/run.sh local <label>             this Mac itself (uses sudo when it is passwordless)
#   probe/run.sh vm:<name> <label>         a Fusion VM made by probe/vm/, through its
#                                          disk: each script is queued for the VM's
#                                          boot daemon, the VM runs it as root and
#                                          powers off, and the results are read from
#                                          the disk (no network needed)
#
# The host must allow `sudo -n` (passwordless) for the account SSH signs
# in as, and that account's SSH service should have Full Disk Access.
# SSH_OPTS adds options to every ssh and scp (a key, no host checking):
#   SSH_OPTS="-i ~/.ssh/probe_ed25519 -o StrictHostKeyChecking=no" probe/run.sh probe@172.16.1.5 13-intel
# Everything is written under var/probe/<label>/, which git ignores.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
host=${1:?ssh host, or local}
label=${2:?label for this Mac, e.g. 13-intel}
out="$root/var/probe/$label"
mkdir -p "$out"

vm=${host#vm:}
[[ $host == vm:* ]] && vm_sh="$here/vm/vm.sh" && provision="$here/vm/provision.sh"

run_in_vm() {  # run_in_vm <output file name> <script> [files...]: one boot of the VM
    local result=$1 script=$2; shift 2
    local job; job=$(mktemp /tmp/probe-job.XXXXXX)
    # The files go beside the script in the VM; the job names them there.
    local files=("$script") args=()
    local f; for f in "$@"; do files+=("$f"); args+=("/private/var/db/probe/$(basename "$f")"); done
    printf '/bin/zsh /private/var/db/probe/%s %s > /private/var/db/probe/%s\n' \
        "$(basename "$script")" "${args[*]:-}" "$result" >"$job"
    "$provision" "$vm" job "$job" "${files[@]}"
    rm -f "$job" "$out/$result" "$out/job.log" "$out/job.done"
    "$vm_sh" "$vm" start >/dev/null
    "$vm_sh" "$vm" wait-off 2400 >&2
    # The daemon renames the job to job.done when it has run: until that
    # shows, the disk is being read before the VM's last writes landed.
    local tries
    for tries in $(seq 1 10); do
        "$provision" "$vm" fetch "$out" job.done job.log "$result" 2>/dev/null
        [[ -s $out/job.done && -s $out/$result ]] && break
        echo "probe: the VM's results are not visible yet, waiting" >&2
        sleep 15
    done
    [[ -s $out/job.done ]] || { echo "probe: the VM never ran the job" >&2; exit 1; }
    [[ -s $out/$result ]] || { echo "probe: the VM produced no $result; its job.log:" >&2; cat "$out/job.log" >&2; exit 1; }
}

run_remote() {  # run_remote <script> [args] < nothing; the script goes over stdin
    local script=$1; shift
    if [[ $host == local ]]; then
        if sudo -n true 2>/dev/null; then sudo -n zsh -s "$@" <"$script"
        else echo "probe: no passwordless sudo here; listing as $(id -un) only" >&2; zsh -s "$@" <"$script"; fi
    else
        # shellcheck disable=SC2086
        ssh -o BatchMode=yes -o ConnectTimeout=15 ${SSH_OPTS:-} "$host" "sudo -n zsh -s $*" <"$script"
    fi
}

echo "[1/4] listing $host into $out" >&2
if [[ $host == vm:* ]]; then
    run_in_vm listing.tgz "$here/listing.zsh"
else
    run_remote "$here/listing.zsh" >"$out/listing.tgz"
fi
tar -xzf "$out/listing.tgz" -C "$out"

echo "[2/4] matching the registry's patterns" >&2
python3 "$here/matrix.py" candidates "$label"

echo "[3/4] capturing schemas" >&2
if [[ $host == vm:* ]]; then
    run_in_vm schemas.tgz "$here/schemas.zsh" "$out/candidates.txt"
else
    if [[ $host == local ]]; then
        cp "$out/candidates.txt" /tmp/probe-candidates.txt
    else
        # shellcheck disable=SC2086
        scp -q -o BatchMode=yes ${SSH_OPTS:-} "$out/candidates.txt" "$host:/tmp/probe-candidates.txt"
    fi
    run_remote "$here/schemas.zsh" /tmp/probe-candidates.txt >"$out/schemas.tgz"
fi
tar -xzf "$out/schemas.tgz" -C "$out"

echo "[4/4] matrix" >&2
python3 "$here/matrix.py" matrix
