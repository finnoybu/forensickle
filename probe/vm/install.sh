#!/bin/bash
# Drives the macOS installer in a fresh VM through its console: the
# language screen, a Terminal in the recovery system that formats the
# disk, then the installer itself through to "installing on Macintosh HD".
# The screens and their buttons sat at the same places on Ventura and
# Sonoma at the VM's 1024x768 console; a screenshot at the end says
# whether they did again.
#
#   probe/vm/install.sh <vm>       then probe/vm/finish-install.sh <vm>
#
# Accepting Apple's license is part of installing macOS and is done here.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
vm=${1:?vm name}
V="$here/vm.sh"
shots=~/VMs/$vm/shots
mkdir -p "$shots"
log() { echo "install: $(date +%H:%M:%S) $*" >&2; }

if [[ $("$V" "$vm" status) == stopped ]]; then
    log "starting $vm"
    "$V" "$vm" start >/dev/null
    sleep 100
fi

log "language"
"$V" "$vm" click 504 327; sleep 1
"$V" "$vm" click 878 654; sleep 16

log "recovery Terminal: formatting disk0 as APFS"
"$V" "$vm" click 242 11; sleep 2          # Utilities menu
"$V" "$vm" click 245 63; sleep 8          # Terminal
"$V" "$vm" type 'diskutil eraseDisk APFS "Macintosh HD" disk0; ls /Volumes'
"$V" "$vm" key enter; sleep 25
"$V" "$vm" shot "$shots/install-erase.png" >/dev/null
"$V" "$vm" key super-q; sleep 3           # quit Terminal

log "the installer"
"$V" "$vm" click 454 251; sleep 1         # Install macOS <Name>
"$V" "$vm" click 693 512; sleep 16        # Continue (recovery window)
"$V" "$vm" click 512 634; sleep 12        # Continue (installer, first try)
"$V" "$vm" click 512 634; sleep 10        # Continue (it is busy the first time)
"$V" "$vm" click 557 634; sleep 8         # Agree (the sheet takes a moment on Sequoia)
"$V" "$vm" click 570 444; sleep 10        # Agree (the sheet)
"$V" "$vm" click 416 483; sleep 2         # Macintosh HD
"$V" "$vm" click 557 634; sleep 30        # Continue
"$V" "$vm" shot "$shots/install-started.png" >/dev/null
log "look at $shots/install-started.png: it should say the install is running"
