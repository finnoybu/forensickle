#!/bin/bash
# Probes one Mac over SSH and rebuilds the matrix of every Mac probed so far.
#
#   probe/run.sh <ssh host> <label>        e.g. probe/run.sh ventura-vm 13-intel
#   probe/run.sh local <label>             this Mac itself (uses sudo when it is passwordless)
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
run_remote "$here/listing.zsh" >"$out/listing.tgz"
tar -xzf "$out/listing.tgz" -C "$out"

echo "[2/4] matching the registry's patterns" >&2
python3 "$here/matrix.py" candidates "$label"

echo "[3/4] capturing schemas" >&2
if [[ $host == local ]]; then
    cp "$out/candidates.txt" /tmp/probe-candidates.txt
else
    # shellcheck disable=SC2086
    scp -q -o BatchMode=yes ${SSH_OPTS:-} "$out/candidates.txt" "$host:/tmp/probe-candidates.txt"
fi
run_remote "$here/schemas.zsh" /tmp/probe-candidates.txt >"$out/schemas.tgz"
tar -xzf "$out/schemas.tgz" -C "$out"

echo "[4/4] matrix" >&2
python3 "$here/matrix.py" matrix
