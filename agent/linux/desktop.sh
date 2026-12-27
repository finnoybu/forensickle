#!/bin/sh
# Builds the Linux desktop application: Forensickle with its window, a
# launcher for the desktop's list of applications, its icon, and a script
# that puts them in place.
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
#   agent/linux/desktop.sh             build the agent, then the package
#   agent/linux/desktop.sh --no-build  use the agent already built
#
# The package is written to agent/target/release/forensickle-desktop-<kind>
# and beside it as a .tar.gz, for example forensickle-desktop-x86_64.tar.gz.
# On the machine it is for, unpack it and run ./install.sh (see there).
set -eu

here=$(cd "$(dirname "$0")" && pwd)
agent=$(dirname "$here")
repo=$(dirname "$agent")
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
name="forensickle-desktop-$kind"
out="$release/$name"
rm -rf "$out"
mkdir -p "$out/icons"
cp "$built" "$out/forensickle"
for size in 32 64 128 256 512; do
    cp "$repo/images/png/icon_$size.png" "$out/icons/$size.png"
done
cp "$here/install.sh" "$out/install.sh"
chmod 755 "$out/forensickle" "$out/install.sh"

(cd "$release" && tar -czf "$name.tar.gz" "$name")
"$out/forensickle" --version
echo "$release/$name.tar.gz"
sha256sum "$release/$name.tar.gz" | cut -d' ' -f1
