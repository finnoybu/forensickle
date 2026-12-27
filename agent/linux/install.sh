#!/bin/sh
# Puts the Forensickle desktop application in place, so that it is in the
# desktop's list of applications with its icon. Run it from the unpacked
# package.
#
#   ./install.sh               for you alone: no root rights needed
#   sudo ./install.sh --system for everyone who uses this machine
#   ./install.sh --remove      take away what either of those put in place
#                              (with sudo for --system's)
#
# For you alone, the program goes in ~/.local/lib/forensickle, the launcher
# in ~/.local/share/applications and the icons in ~/.local/share/icons.
# For everyone, in /opt/forensickle, /usr/share/applications and
# /usr/share/icons.
#
# Started from the launcher, Forensickle asks for your password through
# the desktop's own dialog, since collecting needs root rights. Refuse and
# the window still opens, to look at a package collected elsewhere.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
system=0
remove=0
for option in "$@"; do
    case "$option" in
        --system) system=1 ;;
        --remove) remove=1 ;;
        *) echo "error: unknown option $option" >&2; exit 1 ;;
    esac
done

if [ "$system" = 1 ] || { [ "$remove" = 1 ] && [ "$(id -u)" = 0 ]; }; then
    if [ "$(id -u)" != 0 ]; then
        echo "error: --system needs root rights: sudo ./install.sh --system" >&2
        exit 1
    fi
    program=/opt/forensickle
    share=/usr/share
else
    if [ "$(id -u)" = 0 ]; then
        echo "error: run without sudo to install for yourself, or with --system for everyone" >&2
        exit 1
    fi
    program="$HOME/.local/lib/forensickle"
    share="${XDG_DATA_HOME:-$HOME/.local/share}"
fi
launcher="$share/applications/forensickle.desktop"
sizes="32 64 128 256 512"

if [ "$remove" = 1 ]; then
    rm -f "$program/forensickle" "$launcher"
    rmdir "$program" 2>/dev/null || true
    for size in $sizes; do
        rm -f "$share/icons/hicolor/${size}x$size/apps/forensickle.png"
    done
    echo "removed"
    exit 0
fi

mkdir -p "$program" "$share/applications"
# Put in place under another name and then renamed, so that a copy that is
# running does not stand in the way.
cp "$here/forensickle" "$program/forensickle.new"
chmod 755 "$program/forensickle.new"
mv -f "$program/forensickle.new" "$program/forensickle"
for size in $sizes; do
    mkdir -p "$share/icons/hicolor/${size}x$size/apps"
    cp "$here/icons/$size.png" "$share/icons/hicolor/${size}x$size/apps/forensickle.png"
done
cat > "$launcher" <<LAUNCHER
[Desktop Entry]
Type=Application
Name=Forensickle
Comment=Collect forensic artifacts from this machine and read what was collected
Exec="$program/forensickle"
Icon=forensickle
Terminal=false
Categories=System;Security;
StartupWMClass=forensickle
LAUNCHER
chmod 644 "$launcher"
command -v update-desktop-database >/dev/null && update-desktop-database "$share/applications" 2>/dev/null || true
command -v gtk-update-icon-cache >/dev/null && gtk-update-icon-cache -q -t "$share/icons/hicolor" 2>/dev/null || true
echo "installed: $program/forensickle"
echo "Forensickle is now in the list of applications."
