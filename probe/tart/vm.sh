#!/bin/bash
# A Tart VM on an Apple silicon host, made ready for the probe and driven
# without a window. The Intel side's machinery is probe/vm/ (Fusion).
#
#   probe/tart/vm.sh <name> up        start it, wait for SSH, print its address
#   probe/tart/vm.sh <name> down      shut it down and wait until it is off
#   probe/tart/vm.sh <name> prepare   once per VM: the host's key, passwordless
#                                     sudo, and Full Disk Access for SSH
#                                     sessions (a row written into the privacy
#                                     database by root in the guest)
#   probe/tart/vm.sh <name> ssh ...   a command in the VM
#   probe/tart/vm.sh <name> probe <label>
#                                     probe/run.sh against it
#   probe/tart/vm.sh <name> nudge     probe/nudge.zsh in it
#
# The VMs are Cirrus Labs' "vanilla" images (user admin, password admin,
# Remote Login on, System Integrity Protection off) or one set up the same
# way by hand.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
name=${1:?vm name}
stage=${2:?up | down | prepare | ssh | probe | nudge}
shift 2
user=${PROBE_USER:-admin}
password=${PROBE_PASSWORD:-admin}
key=~/.ssh/probe_ed25519
dir=~/.tart/vms/$name
opts=(-i "$key" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10)
log() { echo "tart-vm: $*" >&2; }

[[ -d $dir ]] || { log "no VM named $name (tart list)"; exit 1; }
[[ -f $key ]] || ssh-keygen -q -t ed25519 -N '' -C probe -f "$key"

running() { tart list --format json | python3 -c '
import json,sys
print(any(v["Name"]==sys.argv[1] and v.get("State")=="running" for v in json.load(sys.stdin)))' "$name" | grep -q True; }

address() { tart ip "$name" --wait "${1:-120}" 2>/dev/null; }

with_password() {  # ssh with the password, for the one time before the key is in
    local ask; ask=$(mktemp)
    printf '#!/bin/sh\necho %s\n' "$password" >"$ask"; chmod 700 "$ask"
    SSH_ASKPASS="$ask" SSH_ASKPASS_REQUIRE=force DISPLAY=none \
        ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
            -o PreferredAuthentications=password,keyboard-interactive -o PubkeyAuthentication=no \
            "$user@$1" "${@:2}" </dev/null
    local status=$?
    rm -f "$ask"
    return $status
}

up() {
    if ! running; then
        nohup tart run --no-graphics "$name" >"$dir/run.log" 2>&1 &
        disown
    fi
    local ip; ip=$(address 180) || { log "$name gave no address"; exit 1; }
    for _ in $(seq 1 60); do
        nc -z -G 3 "$ip" 22 2>/dev/null && { echo "$ip"; return; }
        sleep 3
    done
    log "$name is up at $ip but SSH does not answer"; exit 1
}

down() {
    running || return 0
    local ip; ip=$(address 5) || true
    [[ -n ${ip:-} ]] && ssh "${opts[@]}" "$user@$ip" 'sudo -n shutdown -h now' >/dev/null 2>&1 || true
    for _ in $(seq 1 40); do running || break; sleep 3; done
    running && tart stop "$name" >/dev/null 2>&1 || true
    for _ in $(seq 1 20); do running || return 0; sleep 2; done
    log "$name would not stop"; exit 1
}

full_disk_access() {  # full_disk_access <address>
    # The privacy database cannot be reached through the disk as on the
    # Intel side: an Apple silicon guest's data volume is encrypted with
    # a key the host does not have. The vanilla images have System
    # Integrity Protection off, so root in the guest can write the row.
    # With it on, this fails and says so: add
    # /usr/libexec/sshd-keygen-wrapper by hand in System Settings.
    local ip=$1 now; now=$(date +%s)
    # The images already grant it to SSH sessions; then there is nothing
    # to do, whatever the state of System Integrity Protection.
    if ssh "${opts[@]}" "$user@$ip" "sudo -n head -c 16 '/Library/Application Support/com.apple.TCC/TCC.db'" >/dev/null 2>&1; then
        log "SSH sessions already have Full Disk Access"
        return
    fi
    local db='/Library/Application Support/com.apple.TCC/TCC.db'
    local sql="" client
    row() { sql+="INSERT OR REPLACE INTO access (service, client, client_type, auth_value, auth_reason, auth_version, csreq, policy_id, indirect_object_identifier_type, indirect_object_identifier, indirect_object_code_identity, flags, last_modified) VALUES ('kTCCServiceSystemPolicyAllFiles', '$1', $2, 2, 4, 1, NULL, NULL, 0, 'UNUSED', NULL, 0, $now);"; }
    row com.apple.sshd-keygen-wrapper 0
    for client in /usr/libexec/sshd-keygen-wrapper /bin/zsh /bin/bash /bin/sh /usr/bin/sudo; do row "$client" 1; done
    sql+="SELECT 'rows', count(*) FROM access WHERE service = 'kTCCServiceSystemPolicyAllFiles' AND auth_value = 2;"
    ssh "${opts[@]}" "$user@$ip" "csrutil status; sudo -n sqlite3 '$db'" <<<"$sql" >&2 \
        || { log "could not write the privacy database (is System Integrity Protection on?)"; exit 1; }
    # tccd reads the database when it starts.
    ssh "${opts[@]}" "$user@$ip" 'sudo -n killall tccd' 2>/dev/null || true
}

case $stage in
up) up ;;
down) down ;;
ssh) ip=$(up); ssh "${opts[@]}" "$user@$ip" "$@" ;;
prepare)
    ip=$(up)
    if ! ssh "${opts[@]}" -o BatchMode=yes "$user@$ip" true 2>/dev/null; then
        log "installing the host's key"
        with_password "$ip" "mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo '$(cat "$key.pub")' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
    fi
    ssh "${opts[@]}" "$user@$ip" "sudo -n true 2>/dev/null || { echo '$password' | sudo -S sh -c \"echo '$user ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/probe && chmod 440 /etc/sudoers.d/probe\"; }" 2>/dev/null
    ssh "${opts[@]}" "$user@$ip" 'sudo -n true && sw_vers -productVersion && uname -m'
    full_disk_access "$ip"
    log "$name is prepared"
    ;;
probe)
    label=${1:?label}
    ip=$(up)
    SSH_OPTS="${opts[*]}" "$here/../run.sh" "$user@$ip" "$label"
    ;;
nudge)
    ip=$(up)
    ssh "${opts[@]}" "$user@$ip" "sudo -n env PROBE_PASSWORD='$password' zsh -s" <"$here/../nudge.zsh"
    ;;
*) log "unknown stage $stage"; exit 1 ;;
esac
