#!/bin/zsh
# Captures the structure of the files matrix.py picked out of a listing:
# the schema of each SQLite database and the top of each property list.
# A path can stay the same between two versions of macOS while a table or
# a key changes; this is what shows that. Runs on the Mac being probed,
# as root, with the candidates file written by `matrix.py candidates`:
#
#   kind<TAB>path      kind is sqlite or plist
#
# Writes a tar.gz to standard output holding schemas/<path with / as __>:
# `.sql` for a database (read immutable, so the database is not touched),
# `.plist.txt` for a property list, `.err` where one could not be read.
#
#   scp candidates.txt mac:/tmp/probe-candidates.txt
#   ssh mac 'sudo -n zsh -s /tmp/probe-candidates.txt' < schemas.zsh > schemas.tgz
set -u
list=${1:?the candidates file}
out=$(mktemp -d /tmp/probe.XXXXXX) || exit 1
trap 'rm -rf "$out"' EXIT
mkdir -p "$out/schemas"

while IFS=$'\t' read -r kind target; do
    [[ -n ${target:-} ]] || continue
    name=${target//\//__}
    case $kind in
        sqlite)
            sqlite3 -readonly "file:${target}?immutable=1" '.schema' \
                >"$out/schemas/$name.sql" 2>"$out/schemas/$name.err"
            ;;
        plist)
            plutil -p "$target" 2>"$out/schemas/$name.err" | head -500 >"$out/schemas/$name.plist.txt"
            ;;
    esac
    [[ -s "$out/schemas/$name.err" ]] || rm -f "$out/schemas/$name.err"
done <"$list"

print -r -- "probe: $(ls "$out/schemas" | wc -l | tr -d ' ') files captured" >&2
tar -czf - -C "$out" .
