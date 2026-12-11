#!/bin/sh
# Builds Forensickle.app from the release agent.
#
# Finder cannot start a bare program: it hands one to Terminal, which opens
# a window for it. An application bundle is started with no Terminal, has
# its own icon, and has its own line under Full Disk Access in System
# Settings, so that the right is given to Forensickle and not to whatever
# terminal it was started from.
#
#   agent/macos/bundle.sh             build the agent, then the bundle
#   agent/macos/bundle.sh --no-build  use the agent already built
#
# The bundle is written to agent/target/release/Forensickle.app. It is
# signed ad hoc, which is enough to run it on the Mac that built it. A
# bundle for other Macs has to be signed with a Developer ID and notarized,
# which this does not do.
#
# FORENSICKLE_BUNDLE_ID names the bundle, if set.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
agent=$(dirname "$here")
repo=$(dirname "$agent")
release="$agent/target/release"
app="$release/Forensickle.app"
bundle_id=${FORENSICKLE_BUNDLE_ID:-org.finnoybu.forensickle}

if [ "$(uname -s)" != "Darwin" ]; then
    echo "error: an application bundle can only be built on macOS" >&2
    exit 1
fi

if [ "${1:-}" != "--no-build" ]; then
    (cd "$agent" && cargo build --release -p forensickle-agent)
fi
if [ ! -x "$release/forensickle-agent" ]; then
    echo "error: no agent at $release/forensickle-agent" >&2
    exit 1
fi

# "forensickle-agent 0.3.115 (...)": the second word.
version=$("$release/forensickle-agent" --version | awk '{print $2}')

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The icon, at the sizes macOS asks for, from the largest picture there is.
iconset="$work/Forensickle.iconset"
mkdir "$iconset"
source_icon="$repo/images/png/icon_512.png"
for size in 16 32 128 256 512; do
    sips -z "$size" "$size" "$source_icon" --out "$iconset/icon_${size}x${size}.png" >/dev/null
done
for size in 16 32 128 256; do
    double=$((size * 2))
    sips -z "$double" "$double" "$source_icon" --out "$iconset/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$iconset" -o "$work/Forensickle.icns"

# Built beside the old one and put in its place whole.
new="$work/Forensickle.app"
mkdir -p "$new/Contents/MacOS" "$new/Contents/Resources"
cp "$release/forensickle-agent" "$new/Contents/MacOS/forensickle-agent"
cp "$work/Forensickle.icns" "$new/Contents/Resources/Forensickle.icns"
sed -e "s/@VERSION@/$version/g" -e "s/@BUNDLE_ID@/$bundle_id/g" \
    "$here/Info.plist" > "$new/Contents/Info.plist"
codesign --force --sign - "$new" >/dev/null 2>&1

rm -rf "$app"
mv "$new" "$app"
echo "$app"
