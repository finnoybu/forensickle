#!/bin/bash
# Copies a probe's compressed results into the repository so another
# machine can merge them into its matrix after a pull:
#
#   probe/share.sh <label>...      e.g. probe/share.sh 13-intel 13-intel-used
#
# For each label, var/probe/<label>/{listing.tgz,schemas.tgz,system.tsv,
# job.log} go to probe/results/<label>/. The extracted listing (hundreds
# of megabytes) stays out; matrix.py extracts the archives when needed.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
for label in "$@"; do
    src="$root/var/probe/$label"
    [[ -s $src/listing.tgz ]] || { echo "share: no listing.tgz under $src" >&2; exit 1; }
    dest="$root/probe/results/$label"
    mkdir -p "$dest"
    cp "$src/listing.tgz" "$dest/"
    [[ -s $src/schemas.tgz ]] && cp "$src/schemas.tgz" "$dest/"
    [[ -s $src/system.tsv ]] && cp "$src/system.tsv" "$dest/"
    echo "share: $label -> $dest ($(du -sh "$dest" | cut -f1))"
done
