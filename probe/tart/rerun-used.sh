#!/bin/bash
# The used column of one Tart VM again, from its clean copy:
#
#   probe/tart/rerun-used.sh <name> <major>    e.g. probe/tart/rerun-used.sh macos15 15
#
# <name> is thrown away and made afresh from <name>-clean, so nothing an
# earlier nudge or test left in it is counted; then the nudges are run
# and it is probed as <major>-arm-used. For when probe/nudge.zsh has
# gained a step.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
name=${1:?vm name}
major=${2:?macOS major version}
tart list | awk '$1=="local"{print $2}' | grep -qx "$name-clean" || { echo "rerun-used: no $name-clean to start from" >&2; exit 1; }
if tart list | awk '$1=="local"{print $2}' | grep -qx "$name"; then
    "$here/vm.sh" "$name" down
    tart delete "$name"
fi
tart clone "$name-clean" "$name"
"$here/vm.sh" "$name" up >/dev/null
"$here/vm.sh" "$name" nudge
"$here/vm.sh" "$name" probe "$major-arm-used"
"$here/vm.sh" "$name" down
