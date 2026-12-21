#!/bin/bash
# Prepares an installed macOS VM for probing from the host, by editing its
# disk while it is powered off, so that no one has to click through Setup
# Assistant or System Settings in it:
#
#   probe/vm/provision.sh <name> account    an administrator "probe" with the
#                                           host's key, SSH on, sudo without a
#                                           password, Setup Assistant marked done
#   probe/vm/provision.sh <name> fda        Full Disk Access for SSH sessions:
#                                           a row in the system's privacy
#                                           database, which exists after the
#                                           VM's first boot
#   probe/vm/provision.sh <name> mount      mount the VM's volumes and stop
#   probe/vm/provision.sh <name> unmount
#
# The VM's disk is the flat raw file new-vm.sh made, attached with hdiutil.
# The data volume is where every change goes; the system volume is sealed
# and not touched. Needs passwordless sudo on the host.
set -euo pipefail
name=${1:?vm name}
stage=${2:?account | fda | mount | unmount}
dir=~/VMs/$name
flat="$dir/$name-flat.vmdk"
user=${PROBE_USER:-probe}
key=~/.ssh/probe_ed25519
fusion="/Applications/VMware Fusion.app/Contents/Library"
log() { echo "provision: $*" >&2; }

[[ -f $flat ]] || { log "no flat disk at $flat"; exit 1; }
if "$fusion/vmrun" -T fusion list | grep -q "$dir/$name.vmx"; then
    log "$name is running; stop it first"; exit 1
fi

attach() {
    # The container's data volume, mounted, and its path.
    local disk
    disk=$(hdiutil attach -imagekey diskimage-class=CRawDiskImage -nomount "$flat" | awk 'NR==1{print $1}')
    [[ -n $disk ]] || { log "could not attach $flat"; exit 1; }
    echo "$disk" >"$dir/.attached"
    sleep 2
    # The APFS container on the disk and the volume with the Data role.
    local container
    container=$(diskutil apfs list -plist 2>/dev/null | plutil -convert json -o - - | python3 -c '
import json,sys
d=json.load(sys.stdin); disk=sys.argv[1]
for c in d.get("Containers",[]):
    if any(p.get("DeviceIdentifier","").startswith(disk) for p in c.get("PhysicalStores",[])):
        for v in c.get("Volumes",[]):
            if "Data" in v.get("Roles",[]): print(v["DeviceIdentifier"]); break
' "${disk#/dev/}")
    [[ -n $container ]] || { log "no APFS data volume on $disk"; detach; exit 1; }
    diskutil mount "$container" >/dev/null
    data=$(diskutil info -plist "$container" | plutil -extract MountPoint raw -o - -)
    [[ -d $data ]] || { log "data volume did not mount"; detach; exit 1; }
    log "data volume at $data"
}

detach() {
    local disk
    disk=$(cat "$dir/.attached" 2>/dev/null || true)
    [[ -n $disk ]] && hdiutil detach "$disk" -force >/dev/null 2>&1 || true
    rm -f "$dir/.attached"
}

node_cmd() {  # dscl against the VM's local directory node
    sudo -n dscl -f "$data/private/var/db/dslocal/nodes/Default" localonly "$@"
}

account() {
    attach
    local users="/Local/Default/Users/$user"
    if node_cmd -read "$users" >/dev/null 2>&1; then
        log "user $user exists in the VM"
    else
        log "creating user $user"
        node_cmd -create "$users"
        node_cmd -create "$users" UniqueID 501
        node_cmd -create "$users" PrimaryGroupID 20
        node_cmd -create "$users" RealName "Probe"
        node_cmd -create "$users" UserShell /bin/zsh
        node_cmd -create "$users" NFSHomeDirectory "/Users/$user"
        node_cmd -create "$users" GeneratedUID "$(uuidgen)"
        if ! node_cmd -passwd "$users" "$(cat ~/.ssh/probe_password 2>/dev/null || echo probe)" 2>/dev/null; then
            log "could not set a password offline; the key still signs in, set one with passwd over SSH"
        fi
        node_cmd -append /Local/Default/Groups/admin GroupMembership "$user"
        node_cmd -append /Local/Default/Groups/admin GroupMembers "$(node_cmd -read "$users" GeneratedUID | awk '{print $2}')"
    fi
    # A home folder from the template, the host's key, and the rest.
    local home="$data/Users/$user"
    if [[ ! -d $home ]]; then
        log "making the home folder"
        sudo -n ditto "/System/Library/User Template/English.lproj" "$home" 2>/dev/null \
            || sudo -n ditto "/System/Library/User Template/Non_localized" "$home"
    fi
    sudo -n mkdir -p "$home/.ssh"
    sudo -n cp "$key.pub" "$home/.ssh/authorized_keys"
    sudo -n chmod 700 "$home/.ssh"
    sudo -n chmod 600 "$home/.ssh/authorized_keys"
    sudo -n chown -R 501:20 "$home"
    # Setup Assistant done, SSH on at boot, sudo without a password.
    sudo -n touch "$data/private/var/db/.AppleSetupDone"
    local disabled="$data/private/var/db/com.apple.xpc.launchd/disabled.plist"
    sudo -n mkdir -p "$(dirname "$disabled")"
    if [[ -f $disabled ]]; then
        sudo -n plutil -replace com.openssh.sshd -bool NO "$disabled"
    else
        sudo -n sh -c "printf '<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict><key>com.openssh.sshd</key><false/></dict></plist>\n' > '$disabled'"
    fi
    sudo -n mkdir -p "$data/private/etc/sudoers.d"
    echo "$user ALL=(ALL) NOPASSWD: ALL" | sudo -n tee "$data/private/etc/sudoers.d/$user" >/dev/null
    sudo -n chmod 440 "$data/private/etc/sudoers.d/$user"
    sudo -n chown 0:0 "$data/private/etc/sudoers.d/$user"
    log "account done"
    detach
}

fda() {
    attach
    local db="$data/Library/Application Support/com.apple.TCC/TCC.db"
    [[ -f $db ]] || { log "no $db yet: boot the VM once first"; detach; exit 1; }
    log "granting Full Disk Access to sshd in $db"
    local cols
    cols=$(sudo -n sqlite3 "$db" "pragma table_info(access)" | cut -d'|' -f2 | paste -sd, -)
    log "access columns: $cols"
    sudo -n sqlite3 "$db" "INSERT OR REPLACE INTO access (service, client, client_type, auth_value, auth_reason, auth_version, csreq, policy_id, indirect_object_identifier_type, indirect_object_identifier, indirect_object_code_identity, flags, last_modified) VALUES ('kTCCServiceSystemPolicyAllFiles', 'com.apple.sshd-keygen-wrapper', 0, 2, 4, 1, NULL, NULL, 0, 'UNUSED', NULL, 0, strftime('%s','now'));"
    sudo -n sqlite3 "$db" "SELECT service, client, auth_value FROM access WHERE client LIKE '%sshd%';"
    log "fda done"
    detach
}

case $stage in
    account) account ;;
    fda) fda ;;
    mount) attach; echo "$data" ;;
    unmount) detach ;;
    *) log "unknown stage $stage"; exit 2 ;;
esac
