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
#   agent/macos/bundle.sh --notarize  have Apple notarize it, and staple the answer
#
# --universal builds the agent for both processors and joins the two, so
# that the bundle runs on either kind of Mac. It needs both of Rust's
# targets: rustup target add aarch64-apple-darwin x86_64-apple-darwin.
# Without it the bundle runs only on the kind of Mac that built it. The
# two may be given together.
#
# The bundle is written to agent/target/release/Forensickle.app.
#
# Signing. If the keychain holds a "Developer ID Application" identity the
# bundle is signed with it, with the hardened runtime and a timestamp from
# Apple, which is what notarization asks for. A bundle signed so is known
# to macOS as the same program from one build to the next, so Full Disk
# Access given to it once stays given. Without such an identity the bundle
# is signed ad hoc, as it always was: it runs on the Mac that built it,
# another Mac will not open it until the person allows it (Privacy &
# Security, Open Anyway), and each build is a new program to macOS.
#
# Notarizing. A bundle signed with a Developer ID still has to be allowed
# by hand on another Mac unless Apple has notarized it. --notarize sends
# the signed bundle to Apple, waits for the answer (a few minutes), and
# staples the ticket to the bundle so that a Mac with no network can check
# it. It needs the Developer ID signature and credentials kept in the
# keychain beforehand, by the person whose account it is:
#
#   xcrun notarytool store-credentials forensickle-notary --team-id <team>
#
# FORENSICKLE_NOTARY_PROFILE names another profile than forensickle-notary.
# What is sent to Apple is the bundle and nothing else.
#
# FORENSICKLE_BUNDLE_ID names the bundle, if set.
# FORENSICKLE_SIGN_IDENTITY chooses the identity: a name or a hash as
# `security find-identity -v -p codesigning` lists it, or `-` for ad hoc
# whatever the keychain holds. No identity is named in this file: whose
# the build is comes from the keychain of whoever builds it.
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
notarize=no
for option in "$@"; do
    case "$option" in
        --no-build) build=no ;;
        --universal) universal=yes ;;
        --notarize) notarize=yes ;;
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
identity=${FORENSICKLE_SIGN_IDENTITY:-}
if [ -z "$identity" ]; then
    # The first valid Developer ID Application identity, by its hash.
    identity=$(security find-identity -v -p codesigning 2>/dev/null \
        | awk '/"Developer ID Application: /{print $2; exit}')
fi
if [ -z "$identity" ] || [ "$identity" = "-" ]; then
    codesign --force --sign - "$new" >/dev/null 2>&1
    echo "signed ad hoc: this Mac only, and a new program to macOS at each build" >&2
else
    # The first use of the key asks, in a window, whether codesign may
    # use it. A refusal or a missing timestamp server ends the build here.
    if ! codesign --force --options runtime --timestamp --sign "$identity" "$new" 2>"$work/sign.err"; then
        cat "$work/sign.err" >&2
        echo "error: the bundle could not be signed with $identity" >&2
        exit 1
    fi
    signed=developer
fi

if [ "$notarize" = yes ]; then
    if [ "${signed:-}" != developer ]; then
        echo "error: only a bundle signed with a Developer ID can be notarized" >&2
        exit 1
    fi
    profile=${FORENSICKLE_NOTARY_PROFILE:-forensickle-notary}
    # Apple takes an archive, not a folder.
    ditto -c -k --keepParent "$new" "$work/Forensickle.zip"
    echo "sending the bundle to Apple to be notarized; this takes a few minutes" >&2
    if ! xcrun notarytool submit "$work/Forensickle.zip" --keychain-profile "$profile" --wait \
            >"$work/notary.out" 2>&1; then
        cat "$work/notary.out" >&2
        echo "error: the bundle could not be sent to be notarized" >&2
        exit 1
    fi
    if ! grep -q 'status: Accepted' "$work/notary.out"; then
        cat "$work/notary.out" >&2
        # Apple's own account of what it refused, by the submission's id.
        id=$(awk '/^ *id: /{print $2; exit}' "$work/notary.out")
        [ -n "$id" ] && xcrun notarytool log "$id" --keychain-profile "$profile" >&2 || true
        echo "error: Apple did not accept the bundle" >&2
        exit 1
    fi
    if ! xcrun stapler staple "$new" >"$work/staple.out" 2>&1; then
        cat "$work/staple.out" >&2
        echo "error: the notarization was accepted and could not be stapled to the bundle" >&2
        exit 1
    fi
    echo "signed with a Developer ID, notarized by Apple, ticket stapled" >&2
elif [ "${signed:-}" = developer ]; then
    echo "signed with a Developer ID, hardened runtime; not notarized" >&2
fi

mkdir -p "$release"
rm -rf "$app"
mv "$new" "$app"
echo "$app"
