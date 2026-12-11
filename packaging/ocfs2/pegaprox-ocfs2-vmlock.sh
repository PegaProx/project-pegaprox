#!/bin/bash
# PegaProx OCFS2 node bundle 16
# Managed by PegaProx: the hookscript of the VMs on its OCFS2 datastores (the VM start
# guard). Each node keeps a copy of its own in the storage pegaprox-snippets, from its node
# scripts. It hands the phase to the guard of the node that starts the VM: a refusal there (another node
# holds an image of the VM) stops the start; a node without the guard, or one whose guard
# fails, starts the VM all the same.
set -euo pipefail
ROOT=${PEGAPROX_OCFS2_ROOT:-}
PATH=${PEGAPROX_OCFS2_PATH:-/usr/sbin:/usr/bin:/sbin:/bin}
export PATH
guard=$ROOT/usr/lib/pegaprox/ocfs2-vmlock
[ -x "$guard" ] || exit 0
rc=0
"$guard" hook "${1:-}" "${2:-}" || rc=$?
[ "$rc" != 3 ] || exit 1
exit 0
