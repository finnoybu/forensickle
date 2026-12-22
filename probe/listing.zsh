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
#   errors.txt    what find could not look at: a folder refused
#                 here must never be read as "not there"
#   stat-errors.txt  entries find named that stat could not find: the phantoms
#                 of the data volume's System folder, dropped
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

: > "$out/listing.tsv"
: > "$out/errors.txt"
: > "$out/stat-errors.txt"

# Lists one tree. find's walker, given the data volume's root, cannot
# enter that volume's own top-level folders (.fseventsd and the rest come
# back "No such file or directory") and, under its System folder, prints
# the system volume's files at names that do not exist; stat drops those,
# and its complaints are kept apart from find's. A walk that a signal
# interrupts ("fts_read: Interrupted system call", seen on macOS 26) is
# run again, up to three times, and only a complete walk is kept.
list_tree() {
    local try tmp="$out/tree.tmp" err="$out/tree.err"
    for try in 1 2 3 4 5; do
        : > "$tmp"; : > "$err"
        find "$@" -print0 2>>"$err" \
            | xargs -0 stat -f '%HT%t%z%t%N' >>"$tmp" 2>>"$out/stat-errors.txt"
        if grep -q 'Interrupted system call' "$err"; then
            log "  interrupted, listing $1 again ($try)"
            sleep 2
            continue
        fi
        break
    done
    grep -q 'Interrupted system call' "$err" && print -r -- "probe: walk of $1 incomplete after $try tries" >>"$err"
    cat "$tmp" >>"$out/listing.tsv"
    sed "s|^|[$1] |" "$err" >>"$out/errors.txt"
    rm -f "$tmp" "$err"
}

if [[ -n ${PROBE_ROOTS:-} ]]; then
    for root in ${=PROBE_ROOTS}; do
        [[ -e $root ]] || continue
        log "listing $root"
        list_tree "$root" -xdev
    done
else
    # The system volume, which reaches the data volume through firmlinks
    # (/Users, /Library, /private, /Applications ...), without descending
    # into the data volume's mount point as well. One walk per top-level
    # folder, so that an interrupted walk costs one folder, not the rest
    # of the disk.
    log "listing /"
    list_tree / -maxdepth 0
    for entry in /*(DN) /.*(DN); do
        [[ $entry == /. || $entry == /.. ]] && continue
        [[ -d $entry && ! -L $entry ]] || { list_tree "$entry" -maxdepth 0; continue; }
        log "listing $entry"
        list_tree "$entry" -xdev -path /System/Volumes -prune -o
    done
    # The data volume's top-level folders that no firmlink reaches
    # (.fseventsd, .Spotlight-V100, .DocumentRevisions-V100, .Trashes ...),
    # each given to find by name, which it can enter.
    data=/System/Volumes/Data
    if [[ -d $data ]]; then
        typeset -A linked
        if [[ -r /usr/share/firmlinks ]]; then
            while IFS=$'\t' read -r _system target; do
                linked[${target%%/*}]=1
            done </usr/share/firmlinks
        fi
        for entry in "$data"/*(DN); do
            name=${entry:t}
            [[ -n ${linked[$name]:-} ]] && continue
            log "listing $entry"
            list_tree "$entry" -xdev
        done
    fi
fi
log "$(wc -l <"$out/listing.tsv" | tr -d ' ') entries, $(wc -l <"$out/errors.txt" | tr -d ' ') errors, $(wc -l <"$out/stat-errors.txt" | tr -d ' ') dropped by stat"

tar -czf - -C "$out" .
