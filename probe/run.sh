#!/bin/bash
# Probes one Mac over SSH and rebuilds the matrix of every Mac probed so far.
#
#   probe/run.sh <ssh host> <label>        e.g. probe/run.sh ventura-vm 13-intel
#   probe/run.sh local <label>             this Mac itself (uses sudo when it is passwordless)
#   NUDGE=1 probe/run.sh vm:<name> <label> the same, after running nudge.zsh in the VM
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

run_in_vm() {  # run_in_vm <output file name> <script> [files...]: one boot of the VM
    local result=$1 script=$2; shift 2
    "$here/vm/job.sh" "$vm" "$out" "$result" "$script" "$@" >/dev/null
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

if [[ ${NUDGE:-} == 1 && $host == vm:* ]]; then
    echo "[0/4] nudging the VM's features into use" >&2
    run_in_vm nudge.out "$here/nudge.zsh"
    cat "$out/job.log" >&2
fi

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
