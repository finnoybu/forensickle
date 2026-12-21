#!/bin/bash
# From a macOS installer running in a VM to a VM ready for the probe,
# without a hand on it:
#
#   probe/vm/finish-install.sh <vm>          wait for the installed system's first boot
#   probe/vm/finish-install.sh <vm> now      the system is already at Setup Assistant
#
# Waits for the installed system's first boot (it takes a DHCP lease from
# Fusion's NAT at Setup Assistant, which is the one network event the host
# can see), powers the VM off, provisions the probe account and the boot
# daemon offline, boots once with an empty job so the daemon runs and the
# system makes its privacy database and powers off, then grants Full Disk
# Access and auto-login offline. After this, probe/run.sh vm:<vm> <label>.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
vm=${1:?vm name}
mode=${2:-wait}
vm_sh="$here/vm.sh"
provision="$here/provision.sh"
vmx=~/VMs/$vm/$vm.vmx
leases=/var/db/vmware/vmnet-dhcpd-vmnet8.leases
log() { echo "finish-install: $(date +%H:%M:%S) $*" >&2; }

mac=$(awk -F'"' '/ethernet0.generatedAddress =/{print tolower($2)}' "$vmx")
[[ -n $mac ]] || { log "no MAC in $vmx yet"; exit 1; }
lease_count() { { sudo -n grep -c "hardware ethernet $mac" "$leases" 2>/dev/null || true; } | tail -1; }
before=$(lease_count || true); before=${before:-0}
log "waiting for $vm ($mac) to finish installing; leases so far: $before"

# The installer runs for 30 to 50 minutes with two restarts; the system's
# first boot asks for an address.
# Not every version asks for an address at Setup Assistant (Sequoia did
# not), so the wait is capped at 65 minutes and then taken as done.
waited=0
[[ $mode == now ]] && waited=99999
while (( waited < 3900 )); do
    sleep 60; waited=$(( waited + 60 ))
    now=$(lease_count || true); now=${now:-0}
    if (( now > before )); then
        log "the installed system is up (new lease) after ${waited}s"
        break
    fi
    if [[ $("$vm_sh" "$vm" status) == stopped ]]; then
        log "the VM powered off on its own after ${waited}s"; break
    fi
    (( waited % 600 == 0 )) && log "still installing after ${waited}s"
done
sleep 60
"$vm_sh" "$vm" shot ~/VMs/$vm/shots/first-boot.png >/dev/null 2>&1 || true
"$vm_sh" "$vm" kill >/dev/null 2>&1 || true
sleep 5

log "provisioning the account and the daemon"
"$provision" "$vm" account
"$provision" "$vm" daemon
# One boot with an empty job: the daemon runs, the system makes its
# privacy database and the rest of its first-boot state, and powers off.
empty=$(mktemp /tmp/probe-empty.XXXXXX)
echo 'print first boot' >"$empty"
"$here/job.sh" "$vm" ~/VMs/$vm first-boot.out "$empty" >/dev/null
rm -f "$empty"
log "granting Full Disk Access and auto-login"
"$provision" "$vm" fda 2>&1 | tail -1
"$provision" "$vm" autologin 2>&1 | tail -1
log "$vm is ready: probe/run.sh vm:$vm <label>"
