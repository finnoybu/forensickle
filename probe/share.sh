#!/bin/bash
# Copies a probe's compressed results into a private folder that the
# machines sync between them, so another can merge them into its matrix:
#
#   PROBE_RESULTS=<folder> probe/share.sh <label>...
#                                  e.g. probe/share.sh 13-intel 13-intel-used
#
# Never into this repository: it is public, its history is kept, and a
# listing names every file of a Mac, with its accounts and its host.
#
# For each label, var/probe/<label>/{listing.tgz,schemas.tgz,system.tsv}
# go to $PROBE_RESULTS/<label>/. The extracted listing (hundreds of
# megabytes) stays out; matrix.py, given the same PROBE_RESULTS, extracts
# the archives when needed.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
results=${PROBE_RESULTS:?set PROBE_RESULTS to the private folder results are shared through}
case $(cd "$results" 2>/dev/null && pwd -P)/ in
"$(cd "$root" && pwd -P)"/*) echo "share: $results is inside this repository, which is public" >&2; exit 1 ;;
esac
for label in "$@"; do
    src="$root/var/probe/$label"
    [[ -s $src/listing.tgz ]] || { echo "share: no listing.tgz under $src" >&2; exit 1; }
    dest="$results/$label"
    mkdir -p "$dest"
    cp "$src/listing.tgz" "$dest/"
    [[ -s $src/schemas.tgz ]] && cp "$src/schemas.tgz" "$dest/"
    [[ -s $src/system.tsv ]] && cp "$src/system.tsv" "$dest/"
    echo "share: $label -> $dest ($(du -sh "$dest" | cut -f1))"
done
