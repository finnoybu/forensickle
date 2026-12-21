#!/bin/bash
# Turns one of Apple's InstallAssistant.pkg downloads into the things a
# VM can be installed from: the "Install macOS <Name>.app" it carries, and
# a bootable install image made from it (raw, as an .iso).
#
#   probe/vm/make-installer.sh ~/VMs/installers/InstallAssistant-13.7.8.pkg
#
# Writes ~/VMs/apps/Install macOS <Name>.app and ~/VMs/iso/<Name>-<version>.iso.
# Expanding the package needs no privileges; writing the install media
# does (createinstallmedia), so sudo must not ask for a password.
set -euo pipefail
pkg=${1:?InstallAssistant.pkg}
apps=~/VMs/apps
isos=~/VMs/iso
work=~/VMs/work
mkdir -p "$apps" "$isos" "$work"
log() { echo "make-installer: $*" >&2; }

# 1. The application inside the package.
# Apple's installer places the application in /Applications with its
# signature intact. Taking the application out of the package by hand
# (pkgutil --expand-full) leaves one that fails code signing, and the
# macOS installer then calls itself damaged. An application given in
# place of a package is used as it is.
marker="$work/$(basename "$pkg" .pkg).app-name"
if [[ $pkg == *.app ]]; then
    app=$pkg
elif [[ -s $marker && -d "$apps/$(cat "$marker")" ]]; then
    app="$apps/$(cat "$marker")"
else
    log "installing $(basename "$pkg") with Apple's installer (several minutes)"
    before=$(ls -d /Applications/Install\ macOS\ *.app 2>/dev/null || true)
    sudo -n installer -pkg "$pkg" -target / >/dev/null
    placed=$(ls -dt /Applications/Install\ macOS\ *.app | head -1)
    [[ -n $placed && $before != *"$placed"* ]] || placed=$(ls -dt /Applications/Install\ macOS\ *.app | head -1)
    appname=$(basename "$placed")
    log "moving $appname to $apps"
    sudo -n rm -rf "$apps/$appname"
    sudo -n mv "$placed" "$apps/"
    sudo -n chown -R "$(id -u):$(id -g)" "$apps/$appname"
    echo "$appname" >"$marker"
    app="$apps/$appname"
fi
name=$(basename "$app" .app)
# Apple's postinstall links the package file itself in as SharedSupport.dmg
# (the package is a disk image as well as a package); the smaller image
# inside the package is not what the installer expects, and an application
# carrying that one is reported as damaged.
[[ -s "$app/Contents/SharedSupport/SharedSupport.dmg" ]] || { log "$app has no SharedSupport.dmg"; exit 1; }
# The macOS version: from the package's name as queue.sh saves it
# (InstallAssistant-13.7.8.pkg), else from the installer's own metadata,
# which is inside SharedSupport.dmg.
osversion=$(basename "$pkg" .pkg | sed -n 's/^InstallAssistant-\([0-9][0-9.]*\)$/\1/p')
if [[ -z $osversion ]]; then
    mnt=$(mktemp -d /tmp/ss.XXXXXX)
    if hdiutil attach -nobrowse -readonly -quiet -mountpoint "$mnt" "$app/Contents/SharedSupport/SharedSupport.dmg" 2>/dev/null; then
        xml=$(ls "$mnt"/com_apple_MobileAsset_MacSoftwareUpdate/*.xml 2>/dev/null | head -1)
        [[ -n $xml ]] && osversion=$(plutil -extract 'Assets.0.OSVersion' raw -o - "$xml" 2>/dev/null || true)
        hdiutil detach "$mnt" -quiet || true
    fi
    rmdir "$mnt" 2>/dev/null || true
fi
osversion=${osversion:-unknown}
short=${name#Install macOS }
label="$short-$osversion"
log "$name.app, macOS $osversion"

# 2. A bootable install image, 24 GB (Tahoe needs over 19), made the way a USB installer is.
iso="$isos/$label.iso"
if [[ -s $iso ]]; then
    log "$iso exists"
    echo "$iso"
    exit 0
fi
sparse="$work/$label.sparseimage"
mount="$work/mnt-$label"
# A previous attempt may have left the image attached.
hdiutil detach "$mount" -force >/dev/null 2>&1 || true
rm -f "$sparse"
mkdir -p "$mount"
log "creating the install media image"
hdiutil create -quiet -size 24g -fs HFS+J -volname "Install" -type SPARSE -o "$sparse"
hdiutil attach -nobrowse -quiet -noverify -mountpoint "$mount" "$sparse"
log "writing the installer to it (several minutes)"
if ! sudo -n "$app/Contents/Resources/createinstallmedia" --volume "$mount" --nointeraction 2>&1 | sed 's/^/  /' >&2; then
    hdiutil detach "$mount" -force >/dev/null 2>&1 || true
    log "createinstallmedia failed"
    exit 1
fi
# createinstallmedia renames the volume and may remount it by its new name.
hdiutil detach "$mount" -force >/dev/null 2>&1 || true
vol=$(ls -d /Volumes/Install\ macOS\ * 2>/dev/null | head -1)
[[ -n $vol ]] && hdiutil detach "$vol" -force >/dev/null 2>&1 || true
log "converting to a raw image"
hdiutil convert -quiet "$sparse" -format UDTO -o "$isos/$label"
mv "$isos/$label.cdr" "$iso"
rm -f "$sparse"
log "done: $iso"
echo "$iso"
