#!/bin/zsh
# Lists every file on a Mac so the registry's macOS patterns can be checked
# against it from another machine. Runs on the Mac being probed, as root
# with Full Disk Access where possible, with no dependency beyond what a
# fresh macOS has (no Python). Writes a tar.gz to standard output holding:
#
#   system.tsv    the Mac: version, build, architecture, who ran this,
#                 whether it had Full Disk Access, its users
#   listing.tsv   type, size and path of every entry of the system volume
#                 and the data volume (one line each)
#   errors.txt    what find and stat could not look at: a folder refused
#                 here must never be read as "not there"
#
# Run it over SSH from the host:   ssh mac 'sudo -n zsh -s' < listing.zsh > out.tgz
# or on the Mac itself:            sudo zsh listing.zsh > out.tgz
#
# PROBE_ROOTS, when set, names the folders to list instead of the two
# volumes (for a quick check):      PROBE_ROOTS="$HOME/Library" zsh listing.zsh
set -u
out=$(mktemp -d /tmp/probe.XXXXXX) || exit 1
trap 'rm -rf "$out"' EXIT
log() { print -r -- "probe: $*" >&2 }

{
    print "product_version\t$(sw_vers -productVersion)"
    print "build\t$(sw_vers -buildVersion)"
    print "product_name\t$(sw_vers -productName)"
    print "arch\t$(uname -m)"
    print "model\t$(sysctl -n hw.model 2>/dev/null)"
    print "hostname\t$(hostname)"
    print "user\t$(id -un)"
    print "uid\t$(id -u)"
    print "date\t$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    print "sip\t$(csrutil status 2>/dev/null | head -1)"
    if head -c 16 '/Library/Application Support/com.apple.TCC/TCC.db' >/dev/null 2>&1; then
        print "full_disk_access\tyes"
    else
        print "full_disk_access\tno"
    fi
    print "users\t$(dscl . -list /Users UniqueID 2>/dev/null | awk '$2>=500{print $1}' | paste -sd, -)"
    print "roots\t${PROBE_ROOTS:-/ /System/Volumes/Data}"
} > "$out/system.tsv"

roots=(${=PROBE_ROOTS:-/ /System/Volumes/Data})
: > "$out/listing.tsv"
: > "$out/errors.txt"
for root in $roots; do
    [[ -d $root ]] || continue
    log "listing $root"
    # -xdev keeps each volume to itself: the system volume reaches the data
    # volume only through firmlinks, which is why both are listed.
    find "$root" -xdev -print0 2>>"$out/errors.txt" \
        | xargs -0 stat -f '%HT%t%z%t%N' >>"$out/listing.tsv" 2>>"$out/errors.txt"
done
log "$(wc -l <"$out/listing.tsv" | tr -d ' ') entries, $(wc -l <"$out/errors.txt" | tr -d ' ') errors"

tar -czf - -C "$out" .
