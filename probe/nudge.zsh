#!/bin/zsh
# Uses each feature of a fresh Mac once, so the files its artifacts are
# kept in come into being before the Mac is listed a second time. Not a
# simulated person: the least that makes each store appear. Runs as root
# (over SSH, or as a job of the VM's boot daemon) and does the user-facing
# part inside the session of the user logged in at the console, where
# applications can run. On a VM that session comes from auto-login.
#
#   ssh mac 'sudo -n zsh -s' < nudge.zsh
#   probe/run.sh vm:macos13 13-intel-used      (queues it before the listing)
#
# A first listing shows what a fresh Mac lacks; add a nudge here for each
# store that should have appeared and did not. Applications are opened
# with `open` and closed with a signal, never with AppleScript, which
# would ask a privacy question on the screen.
set -u
print -r -- "nudge: starting $(date +%H:%M:%S)" >&2
log() { print -r -- "nudge: $*" >&2 }

# The console session: wait for a person to be logged in (auto-login
# takes a little while after boot).
# Before anyone is in, the console belongs to root or to _windowserver.
# Auto-login takes two minutes on a slow VM; six are allowed.
for _ in $(seq 1 120); do
    console_user=$(stat -f '%Su' /dev/console)
    (( $(id -u "$console_user" 2>/dev/null || echo 0) >= 500 )) && break
    sleep 3
done
if (( $(id -u "${console_user:-root}" 2>/dev/null || echo 0) < 500 )); then
    # On Sequoia the console stays root's until the per-user Setup
    # Assistant of a new account is finished. Ending it completes the
    # login; failing that, the account with user ID 501 is taken if it has
    # a window session.
    if pgrep -x "Setup Assistant" >/dev/null; then
        log "ending the Setup Assistant that holds the console"
        pkill -x "Setup Assistant"; sleep 25
        console_user=$(stat -f '%Su' /dev/console)
    fi
    if (( $(id -u "${console_user:-root}" 2>/dev/null || echo 0) < 500 )); then
        first=$(dscl . -search /Users UniqueID 501 2>/dev/null | awk 'NR==1{print $1}')
        if [[ -n $first ]] && launchctl print "gui/501" >/dev/null 2>&1; then
            log "console owned by $console_user; using $first's window session"
            console_user=$first
        else
            log "no one is logged in at the console; only the shell nudges can run"
            console_user=""
        fi
    fi
fi
if [[ -n $console_user ]]; then
    uid=$(id -u "$console_user")
    home=$(dscl . -read "/Users/$console_user" NFSHomeDirectory 2>/dev/null | sed -n 's/^NFSHomeDirectory: //p')
    # Directory Services can be slow to answer right after boot; the
    # account's folder under /Users is the answer on every Mac probed.
    [[ $home == /* ]] || home=/Users/$console_user
    log "console user $console_user ($uid), home $home"
    # Let the session finish coming up. Sequoia then walks a new account
    # through its own Setup Assistant (terms, Apple ID ...), which covers
    # the screen until answered; ended, the session falls through to the
    # Finder, which is what the nudges need.
    sleep 30
    if pgrep -u "$uid" -x "Setup Assistant" >/dev/null; then
        log "ending the per-user Setup Assistant"
        pkill -u "$uid" -x "Setup Assistant"
        sleep 15
    fi
fi

# Runs a command as the console user, inside their login session. -H:
# from a daemon, sudo leaves HOME as root's, and a shell or less run that
# way would try to write its history under /var/root.
as_user() { launchctl asuser "$uid" sudo -H -u "$console_user" "$@" }

# Runs a command and gives it so many seconds, so that nothing that waits
# for a terminal or a network can hold the whole nudge (macOS has no
# timeout command).
within() {
    local secs=$1; shift
    "$@" & local pid=$!
    local waited=0
    while kill -0 $pid 2>/dev/null && (( waited < secs )); do sleep 1; (( waited++ )); done
    if kill -0 $pid 2>/dev/null; then log "  gave up on $1 after ${secs}s"; kill $pid 2>/dev/null; sleep 1; kill -9 $pid 2>/dev/null; fi
    wait $pid 2>/dev/null
}

# Opens an application, waits, and ends it: saved state, caches,
# preferences and the per-application containers appear.
visit() {
    local app=$1; shift
    [[ -n $console_user ]] || return
    log "open $app $*"
    as_user open -a "$app" "$@" 2>/dev/null || { log "  not opened"; return; }
    sleep 12
    as_user pkill -x "$app" 2>/dev/null || as_user killall "$app" 2>/dev/null
    sleep 3
}

if [[ -n $console_user ]]; then
    visit Safari https://example.com                   # History.db, Downloads.plist, caches
    visit TextEdit
    visit Notes                                        # NoteStore.sqlite
    visit Terminal                                     # terminal saved state, shell history
    visit Mail
    visit Calendar
    visit Contacts
    visit Messages
    visit Music
    visit Photos
    visit Preview
    visit "System Settings" || visit "System Preferences"
    visit Reminders
    visit Maps
    visit Finder

    # A file made, opened, and moved to the Trash: FSEvents, Spotlight,
    # recents, the Trash, Finder's .DS_Store.
    as_user mkdir -p "$home/Documents/probe"
    as_user sh -c "echo probe > '$home/Documents/probe/probe.txt'"
    as_user open "$home/Documents/probe/probe.txt"
    sleep 8
    as_user pkill -x TextEdit 2>/dev/null
    as_user mkdir -p "$home/.Trash"
    as_user mv "$home/Documents/probe/probe.txt" "$home/.Trash/"

    # A download through Safari carries a quarantine mark and an entry in
    # the quarantine events database; curl does not.
    as_user open -a Safari "https://www.apple.com/robots.txt"
    sleep 12
    as_user pkill -x Safari 2>/dev/null

    # Shell histories. A shell saves history only for lines it read
    # interactively, so the commands go in through its input, not -c.
    # Terminal's per-window histories (~/.zsh_sessions) come from
    # /etc/zshrc_Apple_Terminal, which runs when TERM_PROGRAM says so.
    shell_lines() { print 'ls >/dev/null\necho probe\nexit' }
    shell_lines | within 30 as_user env TERM=xterm zsh -i >/dev/null 2>&1
    shell_lines | within 30 as_user env TERM=xterm bash -i >/dev/null 2>&1
    shell_lines | within 30 as_user env TERM=xterm TERM_PROGRAM=Apple_Terminal TERM_SESSION_ID=PROBE0000-0000-0000-0000-000000000001 zsh -i >/dev/null 2>&1
    shell_lines | within 30 as_user env TERM=xterm TERM_PROGRAM=Apple_Terminal TERM_SESSION_ID=PROBE0000-0000-0000-0000-000000000002 bash -i >/dev/null 2>&1
    # less writes ~/.lesshst on leaving, when it had a terminal: script
    # lends it one and passes the keystrokes through.
    print '/probe\nq' | within 30 as_user env TERM=xterm script -q /dev/null less /etc/hosts >/dev/null 2>&1

    # An SSH key pair, and a connection to this Mac (Remote Login is on)
    # that records its host key.
    as_user mkdir -p "$home/.ssh"
    [[ -f $home/.ssh/id_ed25519 ]] || as_user ssh-keygen -q -t ed25519 -N '' -f "$home/.ssh/id_ed25519" </dev/null 2>/dev/null
    within 40 as_user ssh -o StrictHostKeyChecking=accept-new -o BatchMode=yes -o ConnectTimeout=10 127.0.0.1 true 2>/dev/null

    # A crontab of the user's own.
    print '0 3 * * * /usr/bin/true' | within 30 as_user crontab - 2>/dev/null

    # sudo with a password, which is what writes sudo's timestamp: for
    # the length of this command, true needs one (the rule after the
    # probe's NOPASSWD rule wins for that command alone).
    print "$console_user ALL=(ALL) PASSWD: /usr/bin/true" > /etc/sudoers.d/zz-probe-ts
    chmod 440 /etc/sudoers.d/zz-probe-ts
    as_user sudo -k 2>/dev/null
    # The account's password is the probe's own on the Intel VMs; another
    # is given in PROBE_PASSWORD (the Tart images' is `admin`).
    print -r -- "${PROBE_PASSWORD:-probe}" | within 30 as_user sudo -S -p '' /usr/bin/true 2>/dev/null
    rm -f /etc/sudoers.d/zz-probe-ts

    # Finder shown a folder and quit, so it writes the folder's .DS_Store.
    as_user open "$home/Documents"
    sleep 6
    as_user pkill -x Finder 2>/dev/null
    sleep 4

    # An unsigned program, marked as downloaded, opened: Gatekeeper
    # refuses it and notes the refusal (.LastGKReject). The refusal's
    # dialog stays on the screen; nothing waits on it.
    app="$home/Downloads/Probe.app"
    as_user mkdir -p "$app/Contents/MacOS"
    as_user sh -c "printf '#!/bin/sh\nexit 0\n' > '$app/Contents/MacOS/Probe'; chmod +x '$app/Contents/MacOS/Probe'"
    as_user sh -c "cat > '$app/Contents/Info.plist'" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>Probe</string>
  <key>CFBundleIdentifier</key><string>com.probe.unsigned</string>
  <key>CFBundleName</key><string>Probe</string>
  <key>CFBundlePackageType</key><string>APPL</string>
</dict></plist>
EOF
    as_user xattr -w com.apple.quarantine "0083;$(printf '%x' "$(date +%s)");Safari;" "$app" 2>/dev/null
    within 30 as_user open "$app" 2>/dev/null
    sleep 8

    # A launch agent of the user's own.
    as_user mkdir -p "$home/Library/LaunchAgents"
    as_user sh -c "cat > '$home/Library/LaunchAgents/com.probe.hello.plist'" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.probe.hello</string>
  <key>ProgramArguments</key><array><string>/usr/bin/true</string></array>
  <key>RunAtLoad</key><true/>
</dict></plist>
EOF
    as_user launchctl bootstrap "gui/$uid" "$home/Library/LaunchAgents/com.probe.hello.plist" 2>/dev/null

    # Network: a name looked up, a connection made.
    as_user curl -s -m 10 -o /dev/null https://example.com 2>/dev/null
    dscacheutil -q host -a name example.com >/dev/null 2>&1
fi

# Things root can do without a window: a package receipt, an at job, a
# printer, an NFS export, Remote Management's settings, a DHCP lease.
echo "echo probe" | at now + 1 day 2>/dev/null
# A print queue (nothing is printed; lpd to this Mac is never contacted).
# Raw queues are refused on macOS, and "everywhere" asks the printer, so
# a generic PostScript description is used, from CUPS's own sample
# driver or the first PPD macOS ships.
made=""
within 60 lpadmin -p probe -E -v lpd://127.0.0.1/probe -m drv:///sample.drv/generic.ppd 2>/dev/null && made=1
if [[ -z $made ]]; then
    ppd=$(ls /System/Library/Printers/PPDs/Contents/Resources/*.gz 2>/dev/null | head -1)
    [[ -n $ppd ]] && within 60 lpadmin -p probe -E -v lpd://127.0.0.1/probe -P "$ppd" 2>/dev/null && made=1
fi
[[ -n $made ]] || log "lpadmin: no queue made"
# cupsd writes printers.conf a while after the queue is made, not at
# once: a listing taken straight away finds the queue and no file.
if [[ -n $made ]]; then
    for _ in $(seq 1 30); do [[ -s /etc/cups/printers.conf ]] && break; sleep 3; done
    [[ -s /etc/cups/printers.conf ]] || log "printers.conf was not written within 90 seconds"
fi
# /etc/exports is written by whoever sets up NFS; nfsd is left off.
[[ -f /etc/exports ]] || print '/Users/Shared -ro -network 127.0.0.0 -mask 255.0.0.0' > /etc/exports
within 20 nfsd checkexports >/dev/null 2>&1
# Remote Management's settings; since 10.14 kickstart may refuse to turn
# it on, but writes its preferences either way.
within 60 /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart \
    -configure -allowAccessFor -specifiedUsers -access -on -users "${console_user:-root}" -privs -all >/dev/null 2>&1 || true
# A DHCP lease (the VM's network has a DHCP server even when packets
# between host and guest are lost).
for ifc in $(ipconfig getiflist 2>/dev/null); do within 20 ipconfig set "$ifc" DHCP 2>/dev/null; done
sleep 10
log "done"
