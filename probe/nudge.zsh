#!/bin/zsh
# Uses each feature of a fresh Mac once, so the files its artifacts are
# kept in come into being before the Mac is listed a second time. Not a
# simulated person: the least that makes each store appear. Runs on the
# Mac probed, as root over SSH, and does the user-facing part in the
# session of the user who is logged in at the console, where the
# applications can run.
#
#   ssh mac 'sudo -n zsh -s' < nudge.zsh
#
# A first listing shows what a fresh Mac lacks; add a nudge here for each
# store that should have appeared and did not. Several first uses ask a
# privacy question on the screen (Automation, Files and Folders): answer
# it once in the VM and take the snapshot after.
set -u
log() { print -r -- "nudge: $*" >&2 }

console_user=$(stat -f '%Su' /dev/console)
uid=$(id -u "$console_user")
home=$(dscl . -read "/Users/$console_user" NFSHomeDirectory | awk '{print $2}')
log "console user $console_user ($uid), home $home"

# Runs a command as the console user, inside their login session.
as_user() { launchctl asuser "$uid" sudo -u "$console_user" "$@" }

# Opens an application, waits, and quits it: saved state, caches,
# preferences and the per-application containers appear.
visit() {
    local app=$1; shift
    log "open $app $*"
    as_user open -a "$app" "$@" 2>/dev/null || return
    sleep 8
    as_user osascript -e "tell application \"$app\" to quit" 2>/dev/null
    sleep 2
}

# Web and documents.
visit Safari https://example.com                       # History.db, Downloads.plist, caches
visit TextEdit                                         # saved state, recents
visit Notes                                            # NoteStore.sqlite
visit Terminal                                         # terminal saved state, shell history
visit Mail                                             # the Mail folder of this version
visit Calendar
visit Contacts
visit Messages
visit Music
visit Photos
visit Preview
visit "System Settings" 2>/dev/null || visit "System Preferences"

# A file made, opened, moved to the Trash: FSEvents, Spotlight, recents,
# the Trash, Finder's .DS_Store.
as_user mkdir -p "$home/Documents/probe"
as_user sh -c "echo 'probe' > '$home/Documents/probe/probe.txt'"
as_user open "$home/Documents/probe/probe.txt"
sleep 4
as_user osascript -e 'tell application "TextEdit" to quit' 2>/dev/null
as_user osascript -e "tell application \"Finder\" to delete POSIX file \"$home/Documents/probe/probe.txt\"" 2>/dev/null

# A download through a browser carries a quarantine mark and an entry in
# the quarantine events database; curl does not. Safari's own download
# is the one that counts.
as_user open -a Safari "https://www.apple.com/robots.txt"
sleep 8
as_user osascript -e 'tell application "Safari" to quit' 2>/dev/null

# Shell histories and the tools people run.
as_user zsh -ic 'ls >/dev/null; echo probe' 2>/dev/null
as_user bash -ic 'ls >/dev/null' 2>/dev/null
as_user sh -c 'echo probe | less >/dev/null 2>&1' 2>/dev/null

# Persistence stores: a launch agent of the user's own, and a login item.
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
as_user osascript -e 'tell application "System Events" to make login item at end with properties {path:"/System/Applications/Calculator.app", hidden:false}' 2>/dev/null

# Network: a name looked up, a connection made, a share browsed.
as_user curl -s -o /dev/null https://example.com
dscacheutil -q host -a name example.com >/dev/null

# The unified log, power log, analytics: all written on their own. The
# system's own stores (TCC, launchd, Spotlight) exist from first boot.

log "done; take a second listing"
