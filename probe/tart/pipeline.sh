#!/bin/bash
# One Tart VM from a fresh image to both of its columns:
#
#   probe/tart/pipeline.sh <name> <major>     e.g. probe/tart/pipeline.sh macos14 14
#
# prepares it, probes it as <major>-arm, keeps a clean copy (<name>-clean),
# runs the nudges, probes it again as <major>-arm-used, and shuts it down.
# One VM at a time on a 16 GB host.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
name=${1:?vm name}
major=${2:?macOS major version}
vm() { "$here/vm.sh" "$name" "$@"; }
vm prepare
vm probe "$major-arm"
vm down
tart list | awk '$1=="local"{print $2}' | grep -qx "$name-clean" || tart clone "$name" "$name-clean"
vm up >/dev/null
vm nudge
vm probe "$major-arm-used"
vm down
