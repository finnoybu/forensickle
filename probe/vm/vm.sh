#!/bin/bash
# Drives a VM made by new-vm.sh from the command line: power, a look at
# its console, keys and clicks over VNC, its address, and a shell in it.
#
#   probe/vm/vm.sh <name> start | stop | kill | reset | status
#   probe/vm/vm.sh <name> wait-off [seconds]   until the VM powers itself off
#   probe/vm/vm.sh <name> shot [file]          console to ~/VMs/<name>/shots/<time>.png
#   probe/vm/vm.sh <name> key <keys...>        vncdotool keys: enter, tab, space, a, shift-a, cmd-q ...
#   probe/vm/vm.sh <name> type <text>          typed as keystrokes
#   probe/vm/vm.sh <name> click <x> <y>        at console coordinates (the screenshot's pixels)
#   probe/vm/vm.sh <name> move <x> <y>
#   probe/vm/vm.sh <name> ip                   the guest's address on the NAT network
#   probe/vm/vm.sh <name> ssh [command]        as the probe account, by key
#   probe/vm/vm.sh <name> snapshot <label> | revert <label> | snapshots   (clones of the flat disk, not Fusion snapshots)
#
# VNC is vncdotool, installed for the user with pip (~/Library/Python/3.9/bin/vncdo).
set -euo pipefail
name=${1:?vm name}
action=${2:?action}
shift 2
fusion="/Applications/VMware Fusion.app/Contents/Library"
vmrun=("$fusion/vmrun" -T fusion)
dir=~/VMs/$name
vmx="$dir/$name.vmx"
vncdo=$(ls ~/Library/Python/*/bin/vncdo 2>/dev/null | tail -1)
port=$(awk -F'\t' -v n="$name" '$1==n{print $2}' ~/VMs/ports)
vnc=("$vncdo" -s "127.0.0.1::$port")
user=${PROBE_USER:-probe}

guest_ip() {
    # The DHCP lease Fusion's NAT gave the VM's MAC, newest first.
    local mac
    mac=$(awk -F'"' '/ethernet0.generatedAddress =/{print tolower($2)}' "$vmx")
    [[ -n $mac ]] || return 1
    awk -v mac="$mac" 'tolower($0) ~ "hardware ethernet "mac {found=1} /lease /{ip=$2} found && /}/{print ip; exit}' \
        /var/db/vmware/vmnet-dhcpd-vmnet8.leases 2>/dev/null | tail -1
}

case $action in
    start)
        [[ -e $dir/.attached ]] && { echo "vm.sh: $name's disk is mounted on the host; unmount it first" >&2; exit 1; }
        "${vmrun[@]}" start "$vmx" nogui ;;
    stop)     "${vmrun[@]}" stop "$vmx" soft ;;
    kill)     "${vmrun[@]}" stop "$vmx" hard ;;
    reset)    "${vmrun[@]}" reset "$vmx" hard ;;
    status)   "${vmrun[@]}" list | grep -q "$vmx" && echo running || echo stopped ;;
    wait-off)
        # Until the VM powers itself off (a queued job ends in a shutdown).
        limit=${1:-1800}
        for (( waited = 0; waited < limit; waited += 15 )); do
            "${vmrun[@]}" list | grep -q "$vmx" || { echo "off after ${waited}s"; exit 0; }
            sleep 15
        done
        echo "still running after ${limit}s" >&2; exit 1 ;;
    shot)
        mkdir -p "$dir/shots"
        file=${1:-$dir/shots/$(date +%H%M%S).png}
        "${vnc[@]}" capture "$file" >/dev/null 2>&1
        echo "$file" ;;
    key)
        args=()
        for k in "$@"; do args+=(key "$k"); done
        "${vnc[@]}" "${args[@]}" >/dev/null 2>&1 ;;
    type)
        # Fusion's VNC server takes keysyms without their shift state, so a
        # capital or a shifted symbol must be sent as shift plus the plain
        # key. Every character becomes one key press.
        args=()
        text="$*"
        shifted='~!@#$%^&*()_+{}|:"<>?'
        plain='`1234567890-=[]\;'"'"',./'
        for (( i = 0; i < ${#text}; i++ )); do
            c=${text:i:1}
            case $c in
                ' ') args+=(key space) ;;
                [A-Z]) args+=(key "shift-$(tr 'A-Z' 'a-z' <<<"$c")") ;;
                [a-z0-9]) args+=(key "$c") ;;
                *)
                    idx=$(awk -v s="$shifted" -v c="$c" 'BEGIN{print index(s,c)}')
                    if (( idx > 0 )); then
                        args+=(key "shift-${plain:idx-1:1}")
                    else
                        args+=(key "$c")
                    fi ;;
            esac
        done
        "${vnc[@]}" "${args[@]}" >/dev/null 2>&1 ;;
    enter)    "${vnc[@]}" key enter >/dev/null 2>&1 ;;
    click)    "${vnc[@]}" move "$1" "$2" click 1 >/dev/null 2>&1 ;;
    move)     "${vnc[@]}" move "$1" "$2" >/dev/null 2>&1 ;;
    ip)       guest_ip ;;
    ssh)
        ip=$(guest_ip) || { echo "vm.sh: no address yet" >&2; exit 1; }
        ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            -o LogLevel=ERROR -o ConnectTimeout=10 "$user@$ip" "$@" ;;
    # Not Fusion's snapshots: after one, the guest writes to a delta disk
    # and the flat image the host reads and edits offline stops being the
    # truth. A baseline is a clone of the flat file (cp -c: instant, and
    # sharing blocks until they diverge), kept beside it.
    snapshot)
        [[ $("${vmrun[@]}" list) == *"$vmx"* ]] && { echo "vm.sh: stop $name first" >&2; exit 1; }
        mkdir -p "$dir/baselines"
        cp -c "$dir/$name-flat.vmdk" "$dir/baselines/${1:?label}-flat.vmdk"
        cp "$dir/$name.nvram" "$dir/baselines/${1}.nvram" 2>/dev/null || true
        echo "baseline $1 kept" ;;
    revert)
        [[ $("${vmrun[@]}" list) == *"$vmx"* ]] && { echo "vm.sh: stop $name first" >&2; exit 1; }
        [[ -f $dir/baselines/${1:?label}-flat.vmdk ]] || { echo "vm.sh: no baseline $1" >&2; exit 1; }
        rm -f "$dir/$name-flat.vmdk"
        cp -c "$dir/baselines/$1-flat.vmdk" "$dir/$name-flat.vmdk"
        cp "$dir/baselines/$1.nvram" "$dir/$name.nvram" 2>/dev/null || true
        echo "reverted to $1" ;;
    snapshots) ls "$dir/baselines" 2>/dev/null | sed 's/-flat.vmdk$//' | grep -v nvram ;;
    *) echo "vm.sh: unknown action $action" >&2; exit 2 ;;
esac
