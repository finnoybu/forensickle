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
#   probe/vm/provision.sh <name> daemon     a launch daemon that, at every boot,
#                                           sets the VM up and runs a queued job
#   probe/vm/provision.sh <name> job <script> [files...]
#                                           queue a script for the daemon: it runs
#                                           as root at the next boot, then the VM
#                                           powers off
#   probe/vm/provision.sh <name> fetch <folder> <files...>
#                                           copy results out of the probe folder
#   probe/vm/provision.sh <name> bootlog    the daemon's log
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
# After a power-off the VM's process and lock files linger for a moment;
# attaching the disk before they are gone gives a stale, partial view.
for _ in $(seq 1 30); do
    pgrep -f "vmware-vmx.*$dir/$name.vmx" >/dev/null || { compgen -G "$dir/*.lck" >/dev/null || break; }
    sleep 1
done
if pgrep -f "vmware-vmx.*$dir/$name.vmx" >/dev/null; then
    log "$name's process is still running; stop it first"; exit 1
fi

attach() {
    # The container's data volume, mounted, and its path.
    local disk
    # The VM writes the raw image past the host's page cache, so without
    # a flush the next attach sees stale pages: files missing, and writes
    # that never reach the file.
    sudo -n purge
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
    # The mount point is there before the volume's contents are: wait for
    # a folder every data volume has.
    for _ in $(seq 1 20); do
        [[ -d "$data/private/var/db" ]] && break
        sleep 1
    done
    [[ -d "$data/private/var/db" ]] || { log "data volume mounted but empty at $data"; detach; exit 1; }
    # The host ignores ownership on a volume it did not make, and would
    # write every file as "unknown": sshd then refuses the key file and
    # sudo the sudoers file. Owners must be real.
    sudo -n diskutil enableOwnership "$data" >/dev/null
    log "data volume at $data"
}

detach() {
    local disk
    sync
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
    # PlistBuddy, because plutil reads the dots in the key as a key path.
    [[ -f $disabled ]] || sudo -n sh -c "printf '<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict/></plist>\n' > '$disabled'"
    sudo -n /usr/libexec/PlistBuddy -c "Set :com.openssh.sshd false" "$disabled" 2>/dev/null \
        || sudo -n /usr/libexec/PlistBuddy -c "Add :com.openssh.sshd bool false" "$disabled"
    sudo -n /usr/libexec/PlistBuddy -c "Print :com.openssh.sshd" "$disabled" | sed 's/^/sshd disabled = /' >&2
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
    # Bundle clients (type 0) and path clients (type 1). A launch daemon's
    # children are attributed to the daemon's program, /bin/bash; the
    # others are granted too in case a tool is attributed on its own.
    local now; now=$(date +%s)
    local client
    for client in 'com.apple.sshd-keygen-wrapper|0'; do
        sudo -n sqlite3 "$db" "INSERT OR REPLACE INTO access (service, client, client_type, auth_value, auth_reason, auth_version, csreq, policy_id, indirect_object_identifier_type, indirect_object_identifier, indirect_object_code_identity, flags, last_modified) VALUES ('kTCCServiceSystemPolicyAllFiles', '${client%|*}', ${client#*|}, 2, 4, 1, NULL, NULL, 0, 'UNUSED', NULL, 0, $now);"
    done
    for client in /bin/bash /bin/zsh /bin/sh /usr/bin/find /usr/bin/stat /usr/bin/xargs /usr/bin/sqlite3 /usr/bin/plutil /usr/bin/tar /usr/bin/sudo; do
        sudo -n sqlite3 "$db" "INSERT OR REPLACE INTO access (service, client, client_type, auth_value, auth_reason, auth_version, csreq, policy_id, indirect_object_identifier_type, indirect_object_identifier, indirect_object_code_identity, flags, last_modified) VALUES ('kTCCServiceSystemPolicyAllFiles', '$client', 1, 2, 4, 1, NULL, NULL, 0, 'UNUSED', NULL, 0, $now);"
    done
    sudo -n sqlite3 "$db" "SELECT client, client_type, auth_value FROM access WHERE service = 'kTCCServiceSystemPolicyAllFiles';"
    log "fda done"
    detach
}

daemon() {
    # A launch daemon that runs at every boot as root: turns Remote Login
    # on the way System Settings does, keeps the VM awake, sets the clock,
    # and writes what the network looks like from inside to
    # /private/var/log/probe-boot.log, which `log` reads back offline. It
    # is the channel into a VM whose console and network are both silent.
    attach
    local dir="$data/private/var/db/probe"
    sudo -n mkdir -p "$dir"
    sudo -n tee "$dir/boot.sh" >/dev/null <<'SCRIPT'
#!/bin/bash
# Traces that need nothing else to work: a marker, and lines in syslog.
touch /Users/Shared/probe-boot-ran
logger -t probe-boot "boot script started"
exec >>/private/var/log/probe-boot.log 2>&1
echo "=== boot $(date) ==="
sw_vers | tr '\n' ' '; echo; uname -mr
systemsetup -setremotelogin on 2>&1
launchctl enable system/com.openssh.sshd 2>&1
pmset -a sleep 0 displaysleep 0 disksleep 0 2>&1
systemsetup -settimezone America/New_York 2>&1 | grep -v 'already'
echo "--- interfaces ---"; ifconfig en0 2>&1 | grep -E 'inet |status'
echo "--- probe folder ---"; ls -la /private/var/db/probe 2>&1
# A job left in the probe folder: run it as root, keep its output, and
# power off so the host can read the results from the disk.
job=/private/var/db/probe/job.zsh
if [[ -s $job ]]; then
    echo "--- job $(date) ---"
    cd /private/var/db/probe
    /bin/zsh "$job" >/private/var/db/probe/job.log 2>&1
    echo "job exit $?"
    mv "$job" /private/var/db/probe/job.done
    echo "=== shutting down $(date) ==="
    sync
    shutdown -h now
fi
echo "=== done $(date) ==="
SCRIPT
    sudo -n chmod 755 "$dir/boot.sh"
    sudo -n chown 0:0 "$dir" "$dir/boot.sh"
    local plist="$data/Library/LaunchDaemons/com.forensickle.probe-boot.plist"
    sudo -n tee "$plist" >/dev/null <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.forensickle.probe-boot</string>
  <key>ProgramArguments</key><array><string>/bin/bash</string><string>/private/var/db/probe/boot.sh</string></array>
  <key>RunAtLoad</key><true/>
  <key>StandardOutPath</key><string>/private/var/db/probe/launchd-stdout.log</string>
  <key>StandardErrorPath</key><string>/private/var/db/probe/launchd-stderr.log</string>
</dict></plist>
PLIST
    sudo -n chmod 644 "$plist"
    sudo -n chown 0:0 "$plist"
    log "daemon installed"
    detach
}

job() {
    # Queues a script for the daemon to run as root at the next boot, with
    # any files it needs beside it, in /private/var/db/probe/.
    local script=${1:?script}; shift
    attach
    local dir="$data/private/var/db/probe"
    sudo -n mkdir -p "$dir"
    sudo -n rm -f "$dir/job.done" "$dir/job.log"
    local f
    for f in "$@"; do
        sudo -n cp "$f" "$dir/"
        sudo -n chown 0:0 "$dir/$(basename "$f")"
    done
    sudo -n cp "$script" "$dir/job.zsh"
    sudo -n chown 0:0 "$dir/job.zsh"
    log "job queued: $(basename "$script")"
    detach
}

fetch() {
    # Copies files out of the probe folder once the VM has powered off.
    local dest=${1:?destination folder}; shift
    attach
    local f tries
    for f in "$@"; do
        # The volume's deeper folders can appear a few seconds after the mount.
        for tries in $(seq 1 15); do
            sudo -n test -e "$data/private/var/db/probe/$f" && break
            sleep 2
        done
        if sudo -n test -e "$data/private/var/db/probe/$f"; then
            sudo -n cp "$data/private/var/db/probe/$f" "$dest/"
            sudo -n chown "$(id -u)" "$dest/$f"
            log "fetched $f ($(stat -f %z "$dest/$f") bytes)"
        else
            log "no $f in the VM"
        fi
    done
    detach
}

bootlog() {
    attach
    sudo -n cat "$data/private/var/log/probe-boot.log" 2>&1 | tail -60
    detach
}

case $stage in
    account) account ;;
    fda) fda ;;
    daemon) daemon ;;
    job) shift 2; job "$@" ;;
    fetch) shift 2; fetch "$@" ;;
    bootlog) bootlog ;;
    mount) attach; echo "$data" ;;
    unmount) detach ;;
    *) log "unknown stage $stage"; exit 2 ;;
esac
