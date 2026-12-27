#!/bin/sh
# Builds the standard Linux agent: one file that runs on any Linux of this
# processor's kind, whatever C library it has, or none.
#
# An ordinary build asks for a C library at least as new as the one on the
# machine that built it, and does not start on an older system. This one
# has musl, a small C library, inside it. It is for the command line: a
# program built this way cannot load what a desktop draws windows with. For
# the window, build the desktop application: agent/linux/desktop.sh
#
#   agent/linux/build.sh
#
# It needs musl's compiler (Debian and Ubuntu: apt install musl-tools) and
# Rust's target (rustup target add x86_64-unknown-linux-musl).
#
# The program is written to agent/target/release/forensickle-linux-<kind>,
# for example forensickle-linux-x86_64.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
agent=$(dirname "$here")

if [ "$(uname -s)" != "Linux" ]; then
    echo "error: the Linux agent is built on Linux" >&2
    exit 1
fi
if [ $# -gt 0 ]; then
    echo "error: unknown option $1" >&2
    exit 1
fi

kind=$(uname -m)
target="$kind-unknown-linux-musl"
if ! command -v musl-gcc >/dev/null; then
    echo "error: musl's compiler is missing (Debian and Ubuntu: sudo apt install musl-tools)" >&2
    exit 1
fi
if ! [ -d "$(rustc --print sysroot)/lib/rustlib/$target" ]; then
    echo "error: Rust's target is missing: rustup target add $target" >&2
    exit 1
fi

(cd "$agent" && cargo build --release -p forensickle-agent \
    --no-default-features --target "$target")

built="$agent/target/$target/release/forensickle-agent"
if ! LC_ALL=C ldd "$built" 2>&1 | grep -qE 'statically linked|not a dynamic'; then
    echo "error: the program built is not self-contained" >&2
    exit 1
fi

out="$agent/target/release/forensickle-linux-$kind"
mkdir -p "$agent/target/release"
cp "$built" "$out"
"$out" --version
echo "$out"
sha256sum "$out" | cut -d' ' -f1
