#!/bin/sh
# Builds Forensickle for a Linux desktop: the agent with its window, as one
# file. Nothing is installed: copy the file to the machine, or to media
# you bring to it, and start it from where it is.
#
# The standard build (agent/linux/build.sh) is one self-contained file for
# the command line, which cannot load what a desktop draws windows with.
# This one is an ordinary build, with the window. It asks for a C library
# at least as new as the one on the machine that built it, so build it on
# the oldest system it has to run on. The window draws with OpenGL on
# Wayland or X11, and asks for root through the desktop's own password
# dialog (polkit's pkexec), as it asks for administrator rights on Windows
# and macOS.
#
#   agent/linux/desktop.sh             build the agent, then name the file
#   agent/linux/desktop.sh --no-build  use the agent already built
#
# The program is written to agent/target/release/forensickle-desktop-<kind>,
# for example forensickle-desktop-x86_64.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
agent=$(dirname "$here")
release="$agent/target/release"

if [ "$(uname -s)" != "Linux" ]; then
    echo "error: the Linux desktop application is built on Linux" >&2
    exit 1
fi
build=1
for option in "$@"; do
    case "$option" in
        --no-build) build=0 ;;
        *) echo "error: unknown option $option" >&2; exit 1 ;;
    esac
done

if [ "$build" = 1 ]; then
    (cd "$agent" && cargo build --release -p forensickle-agent)
fi
built="$release/forensickle-agent"
if ! [ -x "$built" ]; then
    echo "error: there is no agent at $built: run without --no-build" >&2
    exit 1
fi

kind=$(uname -m)
out="$release/forensickle-desktop-$kind"
# One made by an earlier form of this script, which was a folder.
rm -rf "$out" "$out.tar.gz"
cp "$built" "$out"
chmod 755 "$out"
"$out" --version
echo "$out"
sha256sum "$out" | cut -d' ' -f1
