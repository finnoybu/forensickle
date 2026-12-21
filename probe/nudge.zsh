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
    home=$(dscl . -read "/Users/$console_user" NFSHomeDirectory | awk '{print $2}')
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

# Runs a command as the console user, inside their login session.
as_user() { launchctl asuser "$uid" sudo -u "$console_user" "$@" }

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

    # Shell histories.
    as_user zsh -ic 'ls >/dev/null; echo probe' 2>/dev/null
    as_user bash -ic 'ls >/dev/null' 2>/dev/null
    as_user sh -c 'echo probe | less >/dev/null 2>&1' 2>/dev/null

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

# Things root can do without a window: a package receipt, sudo's
# timestamp, an at job, a system launch daemon of the probe's own.
sudo -n -u "${console_user:-root}" sudo -n true 2>/dev/null
echo "echo probe" | at now + 1 day 2>/dev/null
log "done"
