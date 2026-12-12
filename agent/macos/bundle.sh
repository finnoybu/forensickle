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
#   agent/macos/bundle.sh --universal one bundle for Apple silicon and Intel
#
# --universal builds the agent for both processors and joins the two, so
# that the bundle runs on either kind of Mac. It needs both of Rust's
# targets: rustup target add aarch64-apple-darwin x86_64-apple-darwin.
# Without it the bundle runs only on the kind of Mac that built it. The
# two may be given together.
#
# The bundle is written to agent/target/release/Forensickle.app. It is
# signed ad hoc and not notarized, so a Mac it is sent to will not open it
# until the person allows it (Privacy & Security, Open Anyway). A bundle
# that opens without that has to be signed with a Developer ID and
# notarized, which this does not do.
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

build=yes
universal=no
for option in "$@"; do
    case "$option" in
        --no-build) build=no ;;
        --universal) universal=yes ;;
        *) echo "error: unknown option $option" >&2; exit 1 ;;
    esac
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

if [ "$universal" = yes ]; then
    arm="$agent/target/aarch64-apple-darwin/release/forensickle-agent"
    intel="$agent/target/x86_64-apple-darwin/release/forensickle-agent"
    if [ "$build" = yes ]; then
        (cd "$agent" && cargo build --release -p forensickle-agent \
            --target aarch64-apple-darwin --target x86_64-apple-darwin)
    fi
    for built in "$arm" "$intel"; do
        if [ ! -x "$built" ]; then
            echo "error: no agent at $built" >&2
            exit 1
        fi
    done
    program="$work/forensickle-agent"
    lipo -create "$arm" "$intel" -output "$program"
else
    if [ "$build" = yes ]; then
        (cd "$agent" && cargo build --release -p forensickle-agent)
    fi
    program="$release/forensickle-agent"
    if [ ! -x "$program" ]; then
        echo "error: no agent at $program" >&2
        exit 1
    fi
fi

# "forensickle-agent 0.3.115 (...)": the second word.
version=$("$program" --version | awk '{print $2}')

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
cp "$program" "$new/Contents/MacOS/forensickle-agent"
cp "$work/Forensickle.icns" "$new/Contents/Resources/Forensickle.icns"
sed -e "s/@VERSION@/$version/g" -e "s/@BUNDLE_ID@/$bundle_id/g" \
    "$here/Info.plist" > "$new/Contents/Info.plist"
codesign --force --sign - "$new" >/dev/null 2>&1

mkdir -p "$release"
rm -rf "$app"
mv "$new" "$app"
echo "$app"
