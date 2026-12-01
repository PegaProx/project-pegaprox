# -*- coding: utf-8 -*-
"""The steps an OCFS2 job runs on a node, one bash script each - MK Nov 2026

A step is fixed text sent through nodejobs.NodeShell.run(); it is never installed on the
node. What a step needs to know comes on stdin as a document PegaProx renders here from
checked values, and the script reads it again with a pattern per key:

    pegaprox-ocfs2-step <step> 1
    KEY=value
    ...
    end

A key the step does not take, a key twice, a value off its pattern, a document for another
step or one without its end line is refused before anything runs. No value goes through
eval, a source or word splitting; lists are comma lists, split by the script itself.

The answer, every line of it printed by the script itself (output of a command only ever
after "log "):

    ~~pp-ocfs2-step <step> 1
    <one line per action or fact>
    ~~end pp-ocfs2-step <step> ok|refused|failed

  mkfs        formats one heartbeat or data LUN: the map behind its by-id link, the size
              the plan saw, the first and last 16 MiB, then in the same script right
              before mkfs.ocfs2 its holders, partitions, mounts, swap, LVM PVs, signatures
              (wipefs -n, blkid -p) and once more the map and its size; any hit refuses.
              mkfs.ocfs2 never gets --force and always reads /dev/null, so its own
              question about an OCFS2 it finds aborts
  superblock  what is on one LUN (mounted.ocfs2 -d and -f, debugfs.ocfs2) and the features
              it was formatted with: for an import and to check a fresh mkfs from every node
  region      o2cb add-heartbeat for each heartbeat LUN, o2cb heartbeat-mode global
  units       systemctl actions from a fixed list, o2cb's stop with its drop-in taken aside;
              the panic settings and the unit states of o2cb and ocfs2.service noted
              before the first domain and set back by a teardown; the marker that holds a
              node out of its domain for maintenance, and lifting the HA maintenance the
              gate asked for. The SAN unit is never stopped under a running o2cb
  mount       one datastore's unit started or stopped; never umount -l or -f, never a kill:
              a busy mount aborts with the processes that use it. Only the filesystem on
              the map of the LUN the datastore's conf names counts as the datastore; another
              one at the mountpoint fails the step and stays mounted
  probe       O_DIRECT write and read on a datastore, and the io_uring growth test, which
              reports and never fails the step
  verify      the sha256 of cluster.conf and /etc/default/o2cb, the cluster in configfs as
              canonical text (ocfs2_files.configfs_text), the heartbeat in debugfs with each
              region's number, pin and age, the device and process of each region in
              configfs, the regions cluster.conf names in its order, the stamp of the node
              scripts, the OCFS2 mounts and the o2net peers
  apt         apt-get -s, install (which simulates again and refuses removals and upgrades
              of other packages), apt-mark hold and unhold, apt-cache depends

Builders return a Call; run(shell, call) sends it and parse(call, rc, out, err) reads the
answer: {'step', 'ok', 'status', 'error', 'log', ...}. ok is True only for a whole answer
that says the step did all of it. A cut answer, an exit that is not 0, a line the step does
not print, a missing end line: ok False with the reason, never "nothing found".
"""

import collections
import re

from pegaprox.core import nodejobs
from pegaprox.core import ocfs2_files as F
from pegaprox.core import ocfs2_state as S

FORMAT = '1'
OUT_MAX = 128 * 1024
LOG_LINES = 40

# the script's own budget before mkfs; past it the answer could come after PegaProx gave up
MKFS_CHECK_BUDGET = 150
MKFS_RUN = 600
MKFS_TIMEOUT = MKFS_CHECK_BUDGET + MKFS_RUN + 30
APT_RUN = 900

Call = collections.namedtuple('Call', 'step data timeout limit values')

STEPS = ('mkfs', 'superblock', 'region', 'units', 'mount', 'probe', 'verify', 'apt')

UNITS = ('o2cb.service', 'ocfs2.service', 'pegaprox-ocfs2-san.service', 'pegaprox-ocfs2-gate.service',
         'pegaprox-ocfs2-retry.timer', 'pegaprox-ocfs2-retry.service', 'pegaprox-ocfs2-hbwatch.service',
         'pegaprox-ocfs2-trim.timer', 'pegaprox-ocfs2-trim.service')
UNIT_VERBS = ('enable', 'enable-now', 'disable', 'start', 'stop', 'restart', 'mask', 'unmask')
PLAIN_ACTIONS = ('daemon-reload', 'sysctl', 'sysctl-restore', 'units-keep', 'units-restore', 'o2cb-stop',
                 'o2cb-dropin-restore', 'o2cb-dropin-discard', 'leave-hold', 'leave-release', 'ha-maint-release')
SLOW_ACTIONS = ('start', 'restart', 'enable-now', 'o2cb-stop')
# o2cb-stop waits for a reload, the stop and, when o2cb stays up, a second reload
O2CB_STOP_BUDGET = 60 + 300 + 60 + 10
# units-restore: a mask or unmask, then perhaps an enable or a disable, 60 s each
UNITS_RESTORE_BUDGET = 60 + 60 + 20
# where units-keep notes o2cb.service and ocfs2.service as they were before the first domain
UNITS_KEPT = '/var/lib/pegaprox/ocfs2-units-before'
# leave-hold writes it and the node scripts start and mount nothing while it is there; in
# /run, so a reboot clears it
MAINT_MARKER = '/run/pegaprox/ocfs2-maint'
# the gate's note that it asked HA for maintenance; ha-maint-release lifts that maintenance
HA_MARKER = '/var/lib/pegaprox/ocfs2-ha-maint'
# ha-manager gets 30 s, the marker and the answer the rest
HA_RELEASE_BUDGET = 50
APT_ACTIONS = ('simulate', 'install', 'hold', 'unhold', 'depends')


class StepError(ValueError):
    """A value PegaProx will not send to a node."""


def _err(message):
    raise StepError(message)


# ---------------------------------------------------------------------------
# the shell every step shares
# ---------------------------------------------------------------------------

_FRAME = r'''set -euo pipefail
export LC_ALL=C
umask 022
# a test puts the node under another root and its own commands first; sudo -n drops both
# shellcheck disable=SC2034 # a step that reads no file of the node leaves it be
ROOT=${PEGAPROX_OCFS2_ROOT:-}
PATH=${PEGAPROX_OCFS2_PATH:-/usr/sbin:/usr/bin:/sbin:/bin}
export PATH
STEP=__STEP__
printf '~~pp-ocfs2-step %s 1\n' "$STEP"
_end() { printf '~~end pp-ocfs2-step %s %s\n' "$STEP" "$1"; exit "$2"; }
_refuse() { printf 'refused %s\n' "$*"; _end refused 3; }
# shellcheck disable=SC2317,SC2329 # the helpers below are the frame of every step, not all use each
_fail() { printf 'failed %s\n' "$*"; _end failed 1; }
_safe() { local s=${1//[![:print:]]/?}; printf '%s' "${s:0:300}"; }
# lines of a command's output, never more than a screen of them
# shellcheck disable=SC2317,SC2329
_log() { local l n=0; while IFS= read -r l; do n=$((n + 1)); [ "$n" -le 40 ] || break; printf 'log %s\n' "$(_safe "$l")"; done; }

declare -A DOC=()
_fits() {
  local v=$1 rx=$2 lo hi el n=0
  if [ "${rx#list:}" = "$rx" ]; then
    [[ $v =~ $rx ]]
    return
  fi
  rx=${rx#list:}; lo=${rx%%:*}; rx=${rx#*:}; hi=${rx%%:*}; rx=${rx#*:}
  [ -n "$v" ] || return 1
  case $v in ,*|*,|*,,*) return 1 ;; esac
  while IFS= read -r -d , el; do
    n=$((n + 1))
    [[ $el =~ $rx ]] || return 1
  done <<< "$v,"
  [ "$n" -ge "$lo" ] && [ "$n" -le "$hi" ]
}
_doc() {
  local head line k v rx n=0
  IFS= read -r head || _refuse "- there is no document on stdin"
  [ "$head" = "pegaprox-ocfs2-step $STEP 1" ] || _refuse "- the document is not one for this step"
  while :; do
    IFS= read -r line || _refuse "- the document did not come to its end"
    [ "$line" = end ] && break
    n=$((n + 1))
    if [ "$n" -gt 64 ] || [ "${#line}" -gt 8192 ]; then _refuse "- the document is longer than PegaProx sends"; fi
    k=${line%%=*}
    v=${line#*=}
    if [ "$k" = "$line" ] || ! [[ $k =~ ^[A-Z][A-Z0-9_]{0,31}$ ]]; then _refuse "- line $n of the document is no KEY=value"; fi
    rx=$(_key "$k") || _refuse "$k is no key this step takes"
    [ -z "${DOC[$k]+x}" ] || _refuse "$k is in the document twice"
    _fits "$v" "$rx" || _refuse "$k has a value this step does not take"
    DOC[$k]=$v
  done
  if IFS= read -r line || [ -n "${line:-}" ]; then _refuse "- the document goes on after its end"; fi
}
_need() { local k; for k; do [ -n "${DOC[$k]+x}" ] || _refuse "$k is missing from the document"; done; }

# OUT and RC of a command that may hang in the kernel, given up after $1 seconds: what is
# stuck stays stuck, the step goes on and says so. OUT keeps the first 64 KiB; CUT=1 says
# more came, so a check that reads OUT as the whole list must not pass on it
OUT=
RC=0
# shellcheck disable=SC2034 # a step that reads no list from OUT leaves it be
CUT=0
# shellcheck disable=SC2317,SC2329,SC2034
_bounded() {
  local t=$1 fd line stop end
  shift
  OUT=; RC=124; CUT=0
  end="~~rc$RANDOM$RANDOM"
  # errexit holds in here too: the exit code is caught, or a failing command would end the
  # subshell before the end line and read as one that hangs
    exec {fd}< <(rc=0; "$@" 2>/dev/null </dev/null || rc=$?; printf '\n%s %s\n' "$end" "$rc")
  stop=$((SECONDS + t))
  while [ "$SECONDS" -lt "$stop" ]; do
    IFS= read -r -t "$((stop - SECONDS))" -u "$fd" line || break
    case $line in "$end "*) RC=${line#"$end "}; break ;; esac
    if [ "${#OUT}" -lt 65536 ]; then OUT+=$line$'\n'; else CUT=1; fi
  done
  exec {fd}<&-
  return 0
}
'''

# what a step adds to the frame, in this order, when it uses it
_PARTS = collections.OrderedDict([
    ('rx_wwid', r'''RX_WWID='^[0-9A-Za-z][0-9A-Za-z._:-]{1,127}$'
'''),
    ('rx_cluster', r'''RX_CLUSTER='^pp[a-z0-9]{10}$'
'''),
    ('rx_storeid', r'''RX_STOREID='^[A-Za-z][A-Za-z0-9_.-]{0,62}[A-Za-z0-9]$'
'''),
    ('rx_pkg', r'''RX_PKG='^[a-z0-9][a-z0-9+.-]{0,63}$'
'''),
    ('sc', r'''# shellcheck disable=SC2317,SC2329 # through _bounded
_sc() { systemctl "$@" 2>&1; }

'''),
    ('dm', r'''BYID=/dev/disk/by-id/dm-uuid-mpath-
# the dm-N behind the by-id link of a WWID, in DM, when the link leads to a device-mapper
# node whose map has exactly this WWID; a path device or another map is no answer
DM=
_dm_of() {
  local w=$1 link t d u dev maj min
  DM=
  link=$ROOT$BYID$w
  [ -L "$link" ] || return 1
  t=$(readlink -f -- "$link") || return 1
  d=${t##*/}
  [[ $d =~ ^dm-[0-9]{1,6}$ ]] && [ "$t" = "$ROOT/dev/$d" ] || return 1
  u=; IFS= read -r u 2>/dev/null < "$ROOT/sys/block/$d/dm/uuid" || [ -n "$u" ] || return 1
  [ "$u" = "mpath-$w" ] || return 1
  dev=; IFS= read -r dev 2>/dev/null < "$ROOT/sys/block/$d/dev" || [ -n "$dev" ] || return 1
  [[ $dev =~ ^[0-9]{1,5}:[0-9]{1,8}$ ]] || return 1
  maj=${dev%%:*}; min=${dev#*:}
  [ "$(stat -L -c '%F %t:%T' -- "$t" 2>/dev/null)" = "$(printf 'block special file %x:%x' "$maj" "$min")" ] || return 1
  DM=$d
}
# shellcheck disable=SC2317,SC2329 # a step that reads no size leaves it be
_bytes_of() {
  local s=
  IFS= read -r s 2>/dev/null < "$ROOT/sys/block/$1/size" || [ -n "$s" ] || { echo 0; return; }
  case $s in ''|*[!0-9]*) echo 0 ;; *) echo $((s * 512)) ;; esac
}
'''),
    ('sb', r'''# "stack cluster flag uuid label" of the row mounted.ocfs2 -d prints for one device, in SB
SB=
_sb() {
  local row
  local -a f
  SB=
  _bounded 20 mounted.ocfs2 -d "$1"
  [ "$RC" = 0 ] || return 2
  row=$(printf '%s' "$OUT" | sed -n '2p')
  [ -n "$row" ] || return 1
  read -r -a f <<< "$row"
  if [ "${#f[@]}" -ge 5 ] && [ "${f[3]}" = G ]; then
    SB="${f[1]} ${f[2]} G ${f[4]} ${f[*]:5}"
  elif [ "${#f[@]}" -ge 4 ]; then
    SB="${f[1]} ${f[2]} - ${f[3]} ${f[*]:4}"
  else
    return 1
  fi
  SB=$(_safe "$SB")
}
'''),
    ('mounted', r'''_mounted() {
  local t
  t=$(findmnt -rn -o FSTYPE --mountpoint "$1" 2>/dev/null) || return 1
  [ "$t" = ocfs2 ]
}
'''),
])

# ---------------------------------------------------------------------------
# the steps
# ---------------------------------------------------------------------------

_MKFS = r'''_key() {
  case $1 in
    KIND) echo '^(heartbeat|data)$' ;;
    WWID) echo "$RX_WWID" ;;
    CLUSTER) echo "$RX_CLUSTER" ;;
    LABEL) echo '^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$' ;;
    SIZE) echo '^[1-9][0-9]{0,17}$' ;;
    SLOTS) echo '^([1-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-5])$' ;;
    *) return 1 ;;
  esac
}
CHECK_BUDGET=__BUDGET__
MKFS_RUN=__RUN__
_doc
_need KIND WWID CLUSTER LABEL SIZE
KIND=${DOC[KIND]}; WWID=${DOC[WWID]}; CLUSTER=${DOC[CLUSTER]}; LABEL=${DOC[LABEL]}; SIZE=${DOC[SIZE]}
if [ "$KIND" = heartbeat ]; then
  [ -z "${DOC[SLOTS]+x}" ] || _refuse "SLOTS is for a data LUN"
  [[ $LABEL =~ ^$CLUSTER-hb([1-9]|[12][0-9]|3[0-2])$ ]] || _refuse "LABEL of a heartbeat LUN is <cluster>-hb<1-32>"
else
  _need SLOTS
fi
DEV=$BYID$WWID
_dm_of "$WWID" || _refuse "$WWID has no multipath map behind $DEV on this node"
FIRST=$DM
HAVE=$(_bytes_of "$DM")
printf 'dev %s %s\n' "$DM" "$HAVE"
[ "$HAVE" = "$SIZE" ] || _refuse "$WWID has $HAVE bytes on this node, the plan saw $SIZE"
[ "$HAVE" -ge 33554432 ] || _refuse "$WWID is smaller than 32 MiB"

slaves=()
for s in "$ROOT/sys/block/$DM/slaves/"*; do
  [ -e "$s" ] || continue
  slaves+=("${s##*/}")
done
[ "${#slaves[@]}" -gt 0 ] || _refuse "the map $DM has no paths"

HITS=0
_hit() { printf 'hit %s\n' "$(_safe "$*")"; HITS=$((HITS + 1)); }
# the slow reads come first, so that what tells whether something uses the LUN is looked
# at last, right before mkfs
# shellcheck disable=SC2317,SC2329 # through _bounded
_zero() {
  dd if="$ROOT$DEV" bs=1M iflag=direct,skip_bytes,count_bytes skip="$1" count=16777216 status=none |
    cmp -s -n 16777216 - /dev/zero
}
for at in head tail; do
  off=0
  [ "$at" = tail ] && off=$((HAVE - 16777216))
  _bounded 40 _zero "$off"
  case $RC in
    0) ;;
    124) _hit "$at" "the read hangs" ;;
    *) _hit "$at" "not zero" ;;
  esac
done
for h in "$ROOT/sys/block/$DM/holders/"*; do
  [ -e "$h" ] || continue
  _hit holder "${h##*/}"
done
for s in "${slaves[@]}"; do
  for h in "$ROOT/sys/block/$s/holders/"*; do
    [ -e "$h" ] || continue
    [ "${h##*/}" = "$DM" ] || _hit holder "${h##*/} on $s"
  done
  for p in "$ROOT/sys/block/$s/$s"[0-9]*; do
    [ -e "$p" ] || continue
    _hit partition "${p##*/}"
  done
done
# a mount or swap under any name counts: by device number and kernel name
nums=()
for d in "$DM" "${slaves[@]}"; do
  n=; IFS= read -r n 2>/dev/null < "$ROOT/sys/block/$d/dev" || true
  [ -n "$n" ] && nums+=("$n")
done
while read -r _ _ mm _; do
  for n in "${nums[@]}"; do
    [ "$mm" = "$n" ] && _hit mounted "$mm"
  done
done < "$ROOT/proc/self/mountinfo"
while read -r sw _; do
  [ "$sw" = Filename ] && continue
  for d in "$DM" "${slaves[@]}"; do
    [ "${sw##*/}" = "$d" ] && _hit swap "$sw"
  done
done < "$ROOT/proc/swaps"
_bounded 30 pvs --readonly --noheadings -o pv_name
[ "$RC" = 0 ] || _refuse "pvs did not answer (exit $RC), whether $WWID is an LVM PV cannot be told"
[ "$CUT" = 0 ] || _refuse "pvs listed more than this step reads, whether $WWID is an LVM PV cannot be told"
while read -r pv; do
  [ -n "$pv" ] || continue
  r=$(readlink -f -- "$ROOT$pv" 2>/dev/null) || r=$pv
  for d in "$DM" "${slaves[@]}"; do
    [ "${r##*/}" = "$d" ] && _hit lvm-pv "$pv"
  done
done <<< "$OUT"
# mkfs.ocfs2 writes over an LVM PV without asking: these are the guard, not its prompt
_bounded 30 wipefs -n -- "$DEV"
[ "$RC" = 0 ] || _refuse "wipefs did not answer (exit $RC)"
if [ -n "${OUT//[[:space:]]/}" ]; then
  _hit signature wipefs
  printf '%s' "$OUT" | _log
fi
_bounded 30 blkid -p -o export -- "$DEV"
case $RC in
  2) ;;
  0) _hit signature "blkid $(printf '%s' "$OUT" | sed -n 's/^TYPE=//p' | head -n 1)" ;;
  *) _refuse "blkid did not answer (exit $RC)" ;;
esac
[ "$HITS" = 0 ] || _refuse "$WWID is in use or not empty on this node"

# the last look: the same map behind the same link with the size the plan saw, and time
# left for mkfs within the wait
{ _dm_of "$WWID" && [ "$DM" = "$FIRST" ]; } || _refuse "the map of $WWID changed while it was checked"
[ "$(_bytes_of "$DM")" = "$SIZE" ] || _refuse "the size of $WWID changed while it was checked"
[ "$SECONDS" -le "$CHECK_BUDGET" ] || _refuse "the checks took ${SECONDS}s, too long to format inside PegaProx's wait"
printf 'mkfs start\n'
rc=0
if [ "$KIND" = heartbeat ]; then
  out=$(timeout -k 10 "$MKFS_RUN" mkfs.ocfs2 --cluster-stack=o2cb --cluster-name="$CLUSTER" --global-heartbeat -L "$LABEL" "$DEV" </dev/null 2>&1) || rc=$?
else
  out=$(timeout -k 10 "$MKFS_RUN" mkfs.ocfs2 -b 4K -C 1M -T vmstore -J block64 -N "${DOC[SLOTS]}" -L "$LABEL" --cluster-stack=o2cb --cluster-name="$CLUSTER" --global-heartbeat "$DEV" </dev/null 2>&1) || rc=$?
fi
printf 'mkfs rc %s\n' "$rc"
if [ "$rc" != 0 ]; then
  printf '%s\n' "$out" | tail -n 20 | _log
  _fail "mkfs.ocfs2 ended with exit $rc"
fi
rc=0
_sb "$DEV" || rc=$?
[ "$rc" = 0 ] || _fail "the new filesystem on $WWID cannot be read back"
printf 'sb %s\n' "$SB"
_end ok 0
'''

_SUPERBLOCK = r'''_key() {
  case $1 in
    WWID) echo "$RX_WWID" ;;
    *) return 1 ;;
  esac
}
_doc
_need WWID
WWID=${DOC[WWID]}
DEV=$BYID$WWID
if ! _dm_of "$WWID"; then
  printf 'nodev\n'
  _end ok 0
fi
printf 'dev %s %s\n' "$DM" "$(_bytes_of "$DM")"
rc=0
_sb "$DEV" || rc=$?
case $rc in
  0) printf 'sb %s\n' "$SB" ;;
  1) printf 'nosb\n'; _end ok 0 ;;
  *) _fail "mounted.ocfs2 cannot read $WWID (exit $RC)" ;;
esac
# the nodes that have it mounted, by the slot map on the LUN
_bounded 20 mounted.ocfs2 -f "$DEV"
row=$(printf '%s' "$OUT" | sed -n '2p')
hdr=$(printf '%s' "$OUT" | sed -n '1p')
col=${hdr%%Nodes*}
if [ "$RC" != 0 ] || [ "$col" = "$hdr" ] || [ -z "$row" ]; then
  printf 'unknown mountedon\n'
else
  nodes=${row:${#col}}
  nodes=${nodes%"${nodes##*[![:space:]]}"}
  if [ "$nodes" = 'Not mounted' ]; then
    printf 'mountedon -\n'
  else
    printf 'mountedon %s\n' "$(_safe "${nodes//, /,}")"
  fi
fi
_bounded 30 debugfs.ocfs2 -R stats "$DEV"
bs=$(printf '%s' "$OUT" | sed -n 's/^[[:space:]]*Block Size Bits: \([0-9]\{1,2\}\)[[:space:]]*Cluster Size Bits: \([0-9]\{1,2\}\)$/\1 \2/p' | head -n 1)
sl=$(printf '%s' "$OUT" | sed -n 's/^[[:space:]]*Max Node Slots: \([0-9]\{1,3\}\)$/\1/p' | head -n 1)
if [ "$RC" = 0 ] && [ -n "$bs" ] && [ -n "$sl" ]; then
  printf 'geometry %s %s %s\n' "$((1 << ${bs% *}))" "$((1 << ${bs#* }))" "$sl"
else
  printf 'unknown geometry\n'
fi
# what preallocation and fast clones need: the names after the numbers of the incompat and
# ro-compat feature lines (unwritten, refcount)
ft=
if [ "$RC" = 0 ]; then
  for k in 'Feature Incompat' 'Feature RO compat'; do
    v=$(printf '%s' "$OUT" | sed -n "s/^[[:space:]]*$k: [0-9]\{1,12\}[[:space:]]*\(.*\)\$/\1/p" | head -n 1)
    ft="$ft $v"
  done
  ft=$(printf '%s' "$ft" | tr -s ' \t' '  ')
  ft=${ft# }; ft=${ft% }
fi
if [[ $ft =~ ^[a-z0-9-]{1,40}( [a-z0-9-]{1,40}){0,63}$ ]] && [ "${#ft}" -le 512 ]; then
  printf 'features %s\n' "$ft"
else
  printf 'unknown features\n'
fi
_bounded 30 debugfs.ocfs2 -R 'stat //global_bitmap' "$DEV"
cl=$(printf '%s' "$OUT" | sed -n 's/^[[:space:]]*Bitmap Total: \([0-9]\{1,12\}\)[[:space:]].*/\1/p' | head -n 1)
if [ "$RC" = 0 ] && [ -n "$cl" ]; then printf 'clusters %s\n' "$cl"; else printf 'unknown clusters\n'; fi
_end ok 0
'''

_REGION = r'''_key() {
  case $1 in
    CLUSTER) echo "$RX_CLUSTER" ;;
    WWIDS) echo "list:1:32:$RX_WWID" ;;
    *) return 1 ;;
  esac
}
_doc
_need CLUSTER WWIDS
CLUSTER=${DOC[CLUSTER]}
CONF=$ROOT/etc/ocfs2/cluster.conf
[[ -f $CONF && ! -L $CONF ]] || _refuse "there is no /etc/ocfs2/cluster.conf to add regions to"
grep -qxF "	name = $CLUSTER" "$CONF" || _refuse "/etc/ocfs2/cluster.conf does not describe $CLUSTER"
IFS=, read -r -a wwids <<< "${DOC[WWIDS]}"
declare -A uuid=()
for w in "${wwids[@]}"; do
  _dm_of "$w" || _refuse "$w has no multipath map on this node"
  [ "$(_bytes_of "$DM")" -gt 0 ] || _refuse "the map of $w has no size on this node"
  rc=0
  _sb "$BYID$w" || rc=$?
  [ "$rc" = 0 ] || _refuse "$w carries no OCFS2 heartbeat region"
  read -r st cl fl u _ <<< "$SB"
  if [ "$st" != o2cb ] || [ "$cl" != "$CLUSTER" ] || [ "$fl" != G ] || ! [[ $u =~ ^[0-9A-F]{32}$ ]]; then
    _refuse "$w is no global heartbeat region of $CLUSTER"
  fi
  uuid[$w]=$u
done
for w in "${wwids[@]}"; do
  u=${uuid[$w]}
  if grep -qxF "	region = $u" "$CONF"; then
    printf 'region %s %s present\n' "$w" "$u"
    continue
  fi
  _bounded 60 o2cb add-heartbeat "$CLUSTER" "$BYID$w"
  [ "$RC" = 0 ] || _fail "o2cb add-heartbeat for $w ended with exit $RC"
  grep -qxF "	region = $u" "$CONF" || _fail "o2cb add-heartbeat for $w left no region in cluster.conf"
  printf 'region %s %s added\n' "$w" "$u"
done
_bounded 60 o2cb heartbeat-mode "$CLUSTER" global
[ "$RC" = 0 ] || _fail "o2cb heartbeat-mode ended with exit $RC"
grep -qxF '	heartbeat_mode = global' "$CONF" || _fail "cluster.conf is not in global heartbeat mode afterwards"
printf 'mode global\n'
sum=$(sha256sum < "$CONF")
printf 'conf %s\n' "${sum%% *}"
_end ok 0
'''

_UNITS = r'''_key() {
  case $1 in
    ACTIONS) echo 'list:1:32:^(daemon-reload|sysctl|sysctl-restore|units-keep|units-restore|o2cb-stop|o2cb-dropin-restore|o2cb-dropin-discard|leave-hold|leave-release|ha-maint-release|(enable|enable-now|disable|start|stop|restart|mask|unmask):[A-Za-z0-9@._-]{1,100})$' ;;
    *) return 1 ;;
  esac
}
_unit() {
  local id
  case $1 in
    o2cb.service|ocfs2.service|pegaprox-ocfs2-san.service|pegaprox-ocfs2-gate.service|pegaprox-ocfs2-retry.timer|pegaprox-ocfs2-retry.service) return 0 ;;
    pegaprox-ocfs2-hbwatch.service|pegaprox-ocfs2-trim.timer|pegaprox-ocfs2-trim.service) return 0 ;;
    pegaprox-ocfs2@*.service)
      id=${1#pegaprox-ocfs2@}; id=${id%.service}
      [[ $id =~ $RX_STOREID ]] || return 1
      case $id in domain|bundle) return 1 ;; esac
      return 0 ;;
  esac
  return 1
}
DROPIN=$ROOT/etc/systemd/system/o2cb.service.d/50-pegaprox.conf
HELD=$ROOT/run/pegaprox-ocfs2/o2cb-50-pegaprox.conf
# what panic_on_oops and panic were before the first apply; on disk, so a teardown after a
# reboot still knows them
KEPT=$ROOT/var/lib/pegaprox/ocfs2-sysctl-before
# the same for o2cb.service's unit file state and whether ocfs2.service was masked
UNITS_KEPT=$ROOT/var/lib/pegaprox/ocfs2-units-before
# while it is there the node left its domain: retry, gate and the mount units hold back
MAINT=$ROOT/run/pegaprox/ocfs2-maint
# the gate notes here that it asked HA for maintenance of this node
HA_MARK=$ROOT/var/lib/pegaprox/ocfs2-ha-maint
_doc
_need ACTIONS
IFS=, read -r -a acts <<< "${DOC[ACTIONS]}"
# all of them checked before the first runs
for a in "${acts[@]}"; do
  case $a in *:*) ;; *) continue ;; esac
  v=${a%%:*}; u=${a#*:}
  _unit "$u" || _refuse "$a names a unit this step does not touch"
  case $v in
    mask|unmask) [ "$u" = ocfs2.service ] || _refuse "$a: only ocfs2.service is masked" ;;
    *) [ "$u" != ocfs2.service ] || _refuse "$a: ocfs2.service is only ever masked" ;;
  esac
  case $v in
    stop|restart) [ "$u" != o2cb.service ] || _refuse "$a: o2cb stops through o2cb-stop only" ;;
  esac
done
_state() { systemctl "$1" -- "$2" 2>/dev/null || true; }
_stopped() { [ "$1" = inactive ] || [ "$1" = failed ]; }
_ok() { printf 'done %s %s\n' "$A" "$(_safe "$*")"; }
# a stop or disable that failed because systemd has no file for the unit: nothing runs
# from it and nothing enables it, as on a node a teardown cleaned before
_no_file() {
  case $1 in stop|disable) ;; *) return 1 ;; esac
  [ "$(systemctl show -p LoadState --value -- "$2" 2>/dev/null || true)" = not-found ] || return 1
  [ "$1" = disable ] || [ "$(_state is-active "$2")" = inactive ]
}
WHY=
_kernel() { local v=; IFS= read -r v 2>/dev/null < "$ROOT/proc/sys/kernel/$1" || true; printf '%s' "$v"; }
_keep_sysctl() {
  local a b tmp
  # a later apply finds the first one's values in place: those are the node's own
  [ ! -L "$KEPT" ] || { WHY="${KEPT#"$ROOT"} is a symbolic link"; return 1; }
  [ ! -e "$KEPT" ] || return 0
  a=$(_kernel panic_on_oops); b=$(_kernel panic)
  { [[ $a =~ ^-?[0-9]{1,10}$ ]] && [[ $b =~ ^-?[0-9]{1,10}$ ]]; } || { WHY="panic_on_oops and panic could not be read"; return 1; }
  mkdir -p -- "${KEPT%/*}"
  tmp=$(mktemp "${KEPT%/*}/.ocfs2-sysctl-XXXXXX") || { WHY="no temporary file next to ${KEPT#"$ROOT"}"; return 1; }
  # errexit does not hold inside _act: a short write would become the baseline for good
  if ! printf 'panic_on_oops=%s\npanic=%s\n' "$a" "$b" > "$tmp" || ! mv -f -T -- "$tmp" "$KEPT"; then
    rm -f -- "$tmp"
    WHY="${KEPT#"$ROOT"} could not be written"
    return 1
  fi
}
# the unit file state of $1 as is-enabled names it, not-installed where systemd has no file
# of it; a failure where neither can be told
_file_state() {
  local s
  s=$(_state is-enabled "$1")
  if [ "$s" = not-found ]; then echo not-installed; return 0; fi
  if [[ $s =~ ^[a-z][a-z-]{0,30}$ ]]; then echo "$s"; return 0; fi
  # an older systemd prints nothing for a unit it has no file of
  if [ -n "$s" ] || [ "$(systemctl show -p LoadState --value -- "$1" 2>/dev/null || true)" != not-found ]; then
    return 1
  fi
  echo not-installed
}
# UNITS_KEPT read strictly into K_O2CB and K_OCFS2: its two lines in their order, nothing more
K_O2CB=
K_OCFS2=
_units_kept() {
  local line k v n=0
  K_O2CB=; K_OCFS2=
  [[ -f $UNITS_KEPT && ! -L $UNITS_KEPT ]] || { WHY="${UNITS_KEPT#"$ROOT"} is not a plain file"; return 1; }
  while IFS= read -r line; do
    n=$((n + 1))
    k=${line%%=*}; v=${line#*=}
    case $n:$k in
      1:o2cb.service) [[ $v =~ ^[a-z][a-z-]{0,30}$ ]] && K_O2CB=$v ;;
      2:ocfs2.service) [[ $v =~ ^(masked|unmasked)$ ]] && K_OCFS2=$v ;;
      *) false ;;
    esac || { WHY="${UNITS_KEPT#"$ROOT"} is not as this step writes it"; return 1; }
  done < "$UNITS_KEPT"
  [[ -n $K_O2CB && -n $K_OCFS2 ]] || { WHY="${UNITS_KEPT#"$ROOT"} is not as this step writes it"; return 1; }
}
_act() {
  local v u s
  case $A in
    daemon-reload)
      _bounded 60 _sc daemon-reload
      [ "$RC" = 0 ] || { WHY="systemctl daemon-reload ended with exit $RC"; return 1; }
      _ok reloaded ;;
    sysctl)
      [ -f "$ROOT/etc/sysctl.d/90-pegaprox-ocfs2.conf" ] || { WHY="/etc/sysctl.d/90-pegaprox-ocfs2.conf is not there"; return 1; }
      _keep_sysctl || return 1
      _bounded 30 sysctl -q -p /etc/sysctl.d/90-pegaprox-ocfs2.conf
      [ "$RC" = 0 ] || { WHY="sysctl ended with exit $RC"; return 1; }
      _ok applied ;;
    sysctl-restore)
      # removing the file changes nothing until the next boot: the node gets its own
      # values back now
      if [ ! -e "$KEPT" ] && [ ! -L "$KEPT" ]; then _ok "nothing kept"; return 0; fi
      [[ -f $KEPT && ! -L $KEPT ]] || { WHY="${KEPT#"$ROOT"} is not a plain file"; return 1; }
      local k line n=0 oops='' pan=''
      while IFS= read -r line; do
        n=$((n + 1))
        k=${line%%=*}; v=${line#*=}
        { [ "$n" -le 2 ] && [[ $v =~ ^-?[0-9]{1,10}$ ]]; } || { WHY="${KEPT#"$ROOT"} is not as this step writes it"; return 1; }
        case $k in
          panic_on_oops) [ -z "$oops" ] && oops=$v ;;
          panic) [ -z "$pan" ] && pan=$v ;;
          *) false ;;
        esac || { WHY="${KEPT#"$ROOT"} is not as this step writes it"; return 1; }
      done < "$KEPT"
      [[ -n $oops && -n $pan ]] || { WHY="${KEPT#"$ROOT"} is not as this step writes it"; return 1; }
      if ! { printf '%s\n' "$oops" > "$ROOT/proc/sys/kernel/panic_on_oops" && printf '%s\n' "$pan" > "$ROOT/proc/sys/kernel/panic"; }; then
        WHY="panic_on_oops and panic could not be set back"
        return 1
      fi
      rm -f -- "$KEPT"
      _ok "panic_on_oops $oops, panic $pan" ;;
    units-keep)
      # the first record stays: a later one would only see what PegaProx set up itself
      [ ! -L "$UNITS_KEPT" ] || { WHY="${UNITS_KEPT#"$ROOT"} is a symbolic link"; return 1; }
      if [ -e "$UNITS_KEPT" ]; then
        _units_kept || return 1
        _ok "kept before: o2cb.service $K_O2CB, ocfs2.service $K_OCFS2"
        return 0
      fi
      local o m tmp
      o=$(_file_state o2cb.service) || { WHY="the unit file state of o2cb.service could not be read"; return 1; }
      m=$(_file_state ocfs2.service) || { WHY="whether ocfs2.service is masked could not be read"; return 1; }
      if [ "$m" = masked ]; then m=masked; else m=unmasked; fi
      mkdir -p -- "${UNITS_KEPT%/*}"
      tmp=$(mktemp "${UNITS_KEPT%/*}/.ocfs2-units-XXXXXX") || { WHY="no temporary file next to ${UNITS_KEPT#"$ROOT"}"; return 1; }
      if ! printf 'o2cb.service=%s\nocfs2.service=%s\n' "$o" "$m" > "$tmp"; then
        rm -f -- "$tmp"
        WHY="${UNITS_KEPT#"$ROOT"} could not be written"
        return 1
      fi
      sync -- "$tmp" 2>/dev/null || true
      mv -f -T -- "$tmp" "$UNITS_KEPT" || { rm -f -- "$tmp"; WHY="${UNITS_KEPT#"$ROOT"} could not be written"; return 1; }
      _ok "o2cb.service $o, ocfs2.service $m" ;;
    units-restore)
      # never a start or a stop: o2cb is enabled where it was enabled and disabled where it
      # was not (the package's postinst may have enabled it since), ocfs2.service masked
      # again only where it was masked. With nothing kept (a domain from before the record,
      # a node cleaned already) ocfs2.service ends unmasked and o2cb stays as it is
      local was=kept
      if [ -e "$UNITS_KEPT" ] || [ -L "$UNITS_KEPT" ]; then
        _units_kept || return 1
      else
        was=nothing; K_O2CB=; K_OCFS2=unmasked
      fi
      if [ "$K_OCFS2" = masked ]; then v=mask; else v=unmask; fi
      _bounded 60 _sc "$v" -- ocfs2.service
      s=$(_state is-enabled ocfs2.service)
      if [ "$RC" != 0 ] || { [ "$v" = mask ] && [ "$s" != masked ]; } || { [ "$v" = unmask ] && [ "$s" = masked ]; }; then
        printf '%s' "$OUT" | _log
        WHY="ocfs2.service is $(_safe "${s:-unknown}") after systemctl $v (exit $RC)"
        # the flow tells the admin something else when there was no note to go by
        [ "$was" = kept ] || WHY="nothing kept; $WHY"
        return 1
      fi
      v=
      if [ "$K_O2CB" = enabled ]; then
        v=enable
      elif [ -n "$K_O2CB" ] && [ "$(_state is-enabled o2cb.service)" = enabled ]; then
        v=disable
      fi
      if [ -n "$v" ]; then
        _bounded 60 _sc "$v" -- o2cb.service
        s=$(_state is-enabled o2cb.service)
        if [ "$RC" != 0 ] || { [ "$v" = enable ] && [ "$s" != enabled ]; } || { [ "$v" = disable ] && [ "$s" = enabled ]; }; then
          printf '%s' "$OUT" | _log
          WHY="o2cb.service is $(_safe "${s:-unknown}") after systemctl $v (exit $RC)"
          return 1
        fi
      fi
      rm -f -- "$UNITS_KEPT" || { WHY="${UNITS_KEPT#"$ROOT"} could not be removed"; return 1; }
      if [ "$was" = kept ]; then _ok "o2cb.service $K_O2CB, ocfs2.service $K_OCFS2"; else _ok "nothing kept"; fi ;;
    o2cb-stop)
      while read -r _ t f _; do
        [ "$f" = ocfs2 ] && { WHY="an OCFS2 filesystem is mounted at $(_safe "$t")"; return 1; }
      done < "$ROOT/proc/self/mounts"
      if [ -f "$DROPIN" ]; then
        mkdir -p -- "${HELD%/*}"
        chmod 0700 -- "${HELD%/*}"
        mv -f -- "$DROPIN" "$HELD" || { WHY="the drop-in of o2cb could not be taken aside"; return 1; }
      fi
      _bounded 60 _sc daemon-reload
      _bounded 300 _sc stop -- o2cb.service
      s=$(_state is-active o2cb.service)
      # stopped only where systemd says so; no answer is no stop
      if ! _stopped "$s"; then
        if [ -f "$HELD" ] && [ ! -e "$DROPIN" ]; then mv -f -- "$HELD" "$DROPIN"; fi
        _bounded 60 _sc daemon-reload
        WHY="o2cb did not stop (it is $(_safe "${s:-unknown}")); its drop-in is back"
        return 1
      fi
      _ok "stopped, drop-in held aside" ;;
    o2cb-dropin-restore)
      if [ -f "$HELD" ]; then
        [ ! -e "$DROPIN" ] || { WHY="a drop-in of o2cb is in place already and one is held aside"; return 1; }
        mkdir -p -- "${DROPIN%/*}"
        mv -f -- "$HELD" "$DROPIN" || { WHY="the drop-in of o2cb could not be put back"; return 1; }
        _bounded 60 _sc daemon-reload
        [ "$RC" = 0 ] || { WHY="systemctl daemon-reload ended with exit $RC"; return 1; }
        _ok restored
      elif [ -f "$DROPIN" ]; then
        # a retry after a restore whose reload failed: systemd may not know the file yet
        _bounded 60 _sc daemon-reload
        [ "$RC" = 0 ] || { WHY="systemctl daemon-reload ended with exit $RC"; return 1; }
        _ok "in place"
      else
        WHY="the drop-in of o2cb is neither in place nor held aside"
        return 1
      fi ;;
    o2cb-dropin-discard)
      rm -f -- "$HELD"
      _ok discarded ;;
    leave-hold)
      local at tmp
      [ ! -L "$MAINT" ] || { WHY="${MAINT#"$ROOT"} is a symbolic link"; return 1; }
      mkdir -p -- "${MAINT%/*}" || { WHY="${MAINT%/*} could not be made"; return 1; }
      tmp=$(mktemp "${MAINT%/*}/.ocfs2-maint-XXXXXX") || { WHY="no temporary file next to ${MAINT#"$ROOT"}"; return 1; }
      at=$(date +%s)
      if ! [[ $at =~ ^[0-9]{1,12}$ ]] || ! printf '%s\n' "$at" > "$tmp" || ! mv -f -T -- "$tmp" "$MAINT"; then
        rm -f -- "$tmp"
        WHY="${MAINT#"$ROOT"} could not be written"
        return 1
      fi
      _ok "$at" ;;
    leave-release)
      rm -f -- "$MAINT" || { WHY="${MAINT#"$ROOT"} could not be removed"; return 1; }
      _ok released ;;
    ha-maint-release)
      local node
      if [ ! -e "$HA_MARK" ] && [ ! -L "$HA_MARK" ]; then _ok "no marker"; return 0; fi
      node=$(hostname -s 2>/dev/null || true)
      [[ $node =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$ ]] || { WHY="the short host name of this node is not one Proxmox VE takes"; return 1; }
      _bounded 30 ha-manager crm-command node-maintenance disable "$node"
      if [ "$RC" != 0 ]; then
        printf '%s' "$OUT" | _log
        WHY="ha-manager node-maintenance disable ended with exit $RC; the marker stays"
        return 1
      fi
      rm -f -- "$HA_MARK" || { WHY="HA maintenance is lifted, but ${HA_MARK#"$ROOT"} could not be removed"; return 1; }
      _ok lifted ;;
    *:*)
      v=${A%%:*}; u=${A#*:}
      if [ "$u" = pegaprox-ocfs2-san.service ] && { [ "$v" = stop ] || [ "$v" = restart ]; }; then
        # o2cb requires the SAN unit: a stop of it takes the heartbeat and every mount down too
        s=$(_state is-active o2cb.service)
        _stopped "$s" || { WHY="o2cb is $(_safe "${s:-unknown}"): a $v of the SAN unit would take o2cb down with it"; return 1; }
      fi
      case $v in
        enable) _bounded 60 _sc enable -- "$u" ;;
        enable-now) _bounded 300 _sc enable --now -- "$u" ;;
        disable) _bounded 60 _sc disable -- "$u" ;;
        start) _bounded 300 _sc start -- "$u" ;;
        stop) _bounded 300 _sc stop -- "$u" ;;
        restart) _bounded 300 _sc restart -- "$u" ;;
        mask) _bounded 60 _sc mask -- "$u" ;;
        unmask) _bounded 60 _sc unmask -- "$u" ;;
      esac
      if [ "$RC" != 0 ]; then
        printf '%s' "$OUT" | _log
        if _no_file "$v" "$u"; then _ok "no unit file"; return 0; fi
        WHY="systemctl $v $u ended with exit $RC"
        return 1
      fi
      # what the unit is afterwards, not what systemctl said; is-active names a state for
      # any unit, so no answer there is no stop
      case $v in
        enable) s=$(_state is-enabled "$u"); [ "$s" = enabled ] ;;
        enable-now) s="$(_state is-enabled "$u") $(_state is-active "$u")"; [ "$s" = 'enabled active' ] ;;
        disable) s=$(_state is-enabled "$u"); [ "$s" != enabled ] ;;
        start|restart) s=$(_state is-active "$u"); [ "$s" = active ] ;;
        stop) s=$(_state is-active "$u"); _stopped "$s" ;;
        mask) s=$(_state is-enabled "$u"); [ "$s" = masked ] ;;
        unmask) s=$(_state is-enabled "$u"); [ "$s" != masked ] ;;
      esac || { WHY="$u is $(_safe "${s:-unknown}") after systemctl $v"; return 1; }
      _ok "$s" ;;
  esac
}
i=0
for A in "${acts[@]}"; do
  i=$((i + 1))
  if ! _act; then
    printf 'fail %s %s\n' "$A" "$(_safe "$WHY")"
    for B in "${acts[@]:$i}"; do printf 'skipped %s\n' "$B"; done
    _end failed 1
  fi
done
_end ok 0
'''

_MOUNT = r'''_key() {
  case $1 in
    ACTION) echo '^(mount|unmount)$' ;;
    STOREID) echo "$RX_STOREID" ;;
    *) return 1 ;;
  esac
}
_doc
_need ACTION STOREID
ID=${DOC[STOREID]}
case $ID in domain|bundle) _refuse "$ID is no datastore id" ;; esac
MP=/mnt/pve/$ID
UNIT=pegaprox-ocfs2@$ID.service
CONF=/etc/pegaprox/ocfs2/$ID.conf
# whether the filesystem at $MP sits on the map of the LUN the datastore's conf names: an
# OCFS2 at the mountpoint is not by that alone this datastore. 2 when the conf names no
# single LUN, so nothing can be told
_ours() {
  local line w='' n=0 lines=0 dev='' got
  [ -f "$ROOT$CONF" ] && [ ! -L "$ROOT$CONF" ] || return 2
  while IFS= read -r line || [ -n "$line" ]; do
    lines=$((lines + 1))
    [ "$lines" -le 200 ] || return 2
    case $line in WWID=*) n=$((n + 1)); w=${line#WWID=} ;; esac
  done < "$ROOT$CONF"
  [ "$n" = 1 ] && [[ $w =~ $RX_WWID ]] || return 2
  _dm_of "$w" || return 1
  IFS= read -r dev 2>/dev/null < "$ROOT/sys/block/$DM/dev" || [ -n "$dev" ] || return 1
  got=$(findmnt -rn -o MAJ:MIN --mountpoint "$MP" 2>/dev/null) || return 1
  [ -n "$dev" ] && [ "$got" = "$dev" ]
}
# fails unless what is mounted at $MP is this datastore; another filesystem stays mounted
_only_ours() {
  local rc=0
  _ours || rc=$?
  [ "$rc" != 2 ] || _fail "$CONF names no single LUN, so whether the OCFS2 at $MP is $ID cannot be told; it stays mounted"
  [ "$rc" = 0 ] || _fail "$MP holds an OCFS2 filesystem that is not on the LUN of $ID; it stays mounted"
}
# shellcheck disable=SC2317,SC2329 # through _bounded
_fuser() { fuser -vm "$MP" 2>&1; }
# the processes on the mount, as fuser -v lists them; nothing is ever killed
_users() {
  local line pid user acc cmd n=0
  _bounded 20 _fuser
  case $RC in 0|1) ;; *) return 2 ;; esac
  while IFS= read -r line; do
    line=${line#"$MP:"}
    read -r user pid acc cmd <<< "$line"
    [[ ${pid:-} =~ ^[0-9]{1,10}$ ]] || continue
    n=$((n + 1))
    printf 'user %s %s %s %s\n' "$pid" "$(_safe "$user")" "$(_safe "$acc")" "$(_safe "${cmd:--}")"
  done <<< "$OUT"
  [ "$n" -eq 0 ]
}
if [ "${DOC[ACTION]}" = mount ]; then
  if _mounted "$MP"; then
    _only_ours
    printf 'mounted %s already\n' "$ID"
    _end ok 0
  fi
  _bounded 330 _sc start -- "$UNIT"
  if _mounted "$MP"; then
    _ours || _fail "$MP is mounted after systemctl start, but not from the LUN of $ID"
    printf 'mounted %s\n' "$ID"
    _end ok 0
  fi
  _bounded 20 journalctl -u "$UNIT" -n 15 -o cat --no-pager
  printf '%s' "$OUT" | _log
  _fail "$ID did not mount (systemctl start ended with exit $RC)"
fi
if ! _mounted "$MP"; then
  printf 'unmounted %s already\n' "$ID"
  _end ok 0
fi
_only_ours
rc=0
_users || rc=$?
[ "$rc" != 2 ] || _fail "whether processes use $MP cannot be told (fuser exit $RC)"
if [ "$rc" = 1 ]; then
  printf 'busy %s\n' "$ID"
  _end failed 1
fi
_bounded 150 _sc stop -- "$UNIT"
if _mounted "$MP"; then
  # mounted without its unit: a plain umount, never -l or -f
  _bounded 60 umount -- "$MP"
fi
if _mounted "$MP"; then
  rc=0
  _users || rc=$?
  printf 'busy %s\n' "$ID"
  _end failed 1
fi
printf 'unmounted %s\n' "$ID"
_end ok 0
'''

_PROBE = r'''_key() {
  case $1 in
    STOREID) echo "$RX_STOREID" ;;
    IO_URING) echo '^[01]$' ;;
    *) return 1 ;;
  esac
}
_doc
_need STOREID IO_URING
ID=${DOC[STOREID]}
case $ID in domain|bundle) _refuse "$ID is no datastore id" ;; esac
MP=/mnt/pve/$ID
_mounted "$MP" || _fail "$MP is no OCFS2 mount on this node"
HOST=$(hostname -s 2>/dev/null || true)
[[ $HOST =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$ ]] || _fail "the short host name of this node is not one Proxmox VE takes"
# each probe writes a file of its own: the gate probes the same mount on its own schedule,
# and a probe that hangs may still hold its file when the next one runs
# shellcheck disable=SC2317,SC2329 # through _bounded, like _uring
_odirect() {
  local f rc=1
  f=$(mktemp -- "$1.XXXXXX") || return 1
  if head -c 4096 /dev/zero | tr '\0' P | dd of="$f" bs=4096 count=1 iflag=fullblock oflag=direct,dsync status=none &&
    dd if="$f" bs=4096 count=1 iflag=direct status=none | cmp -s - <(head -c 4096 /dev/zero | tr '\0' P); then
    rc=0
  fi
  rm -f -- "$f"
  return "$rc"
}
# a fresh qcow2 that grows under io_uring with O_DIRECT: what fails with EIO on OCFS2 over
# dm-multipath, where PVE picks io_uring for a disk without an aio setting
# shellcheck disable=SC2317,SC2329
_uring() {
  local f rc=0
  f=$(mktemp -- "$1.XXXXXX") || return 3
  qemu-img create -q -f qcow2 "$f" 256M || { rm -f -- "$f"; return 3; }
  qemu-io --image-opts "driver=qcow2,file.driver=file,file.filename=$f,file.aio=io_uring,cache.direct=on" \
    -c 'write -P 0x5a 0 1M' -c 'write -P 0x5a 64M 1M' -c 'write -P 0x5a 192M 4M' -c flush 2>&1 || rc=$?
  rm -f -- "$f"
  return "$rc"
}
_bounded 30 _odirect "$ROOT$MP/.pegaprox-probe-$HOST"
case $RC in
  0) printf 'odirect ok\n'; ODIRECT=ok ;;
  124) printf 'odirect hanging\n'; ODIRECT=hanging ;;
  *) printf 'odirect failed\n'; ODIRECT=failed ;;
esac
if [ "${DOC[IO_URING]}" = 0 ]; then
  printf 'uring skipped\n'
elif ! command -v qemu-io >/dev/null 2>&1 || ! command -v qemu-img >/dev/null 2>&1; then
  printf 'uring unavailable\n'
else
  _bounded 60 _uring "$ROOT$MP/.pegaprox-uring-$HOST"
  if [ "$RC" = 124 ]; then
    printf 'uring hanging\n'
  elif printf '%s' "$OUT" | grep -q 'Input/output error'; then
    printf 'uring eio\n'
  elif [ "$RC" = 0 ] && ! printf '%s' "$OUT" | grep -qi 'failed'; then
    printf 'uring ok\n'
  else
    printf 'uring failed\n'
    printf '%s' "$OUT" | _log
  fi
fi
[ "$ODIRECT" = ok ] || _end failed 1
_end ok 0
'''

_VERIFY = r'''_key() {
  case $1 in
    CLUSTER) echo "$RX_CLUSTER" ;;
    *) return 1 ;;
  esac
}
_doc
_need CLUSTER
CLUSTER=${DOC[CLUSTER]}
for pair in cluster.conf:/etc/ocfs2/cluster.conf o2cb:/etc/default/o2cb; do
  f=$ROOT${pair#*:}
  if [ -L "$f" ]; then
    printf 'file %s link\n' "${pair%%:*}"
  elif [ -f "$f" ]; then
    s=$(sha256sum < "$f") || _fail "${pair#*:} cannot be read"
    printf 'file %s %s\n' "${pair%%:*}" "${s%% *}"
  else
    printf 'file %s absent\n' "${pair%%:*}"
  fi
done
R=
_read1() {
  R=
  IFS= read -r R 2>/dev/null < "$1" || [ -n "$R" ] || return 1
  R=${R//[![:graph:]]/?}
}
# the same canonical text as ocfs2_files.configfs_text and ocfs2-mount
_configfs_text() {
  local c=$ROOT/sys/kernel/config/cluster/$1 v d n num ip port r
  printf 'cluster %s\n' "$1"
  for v in heartbeat/mode heartbeat/dead_threshold idle_timeout_ms keepalive_delay_ms reconnect_delay_ms; do
    _read1 "$c/$v" || return 1
    printf '%s %s\n' "${v#heartbeat/}" "$R"
  done
  for d in "$c"/node/*/; do
    [ -d "$d" ] || continue
    n=${d%/}; n=${n##*/}
    _read1 "$d/num" || return 1; num=$R
    _read1 "$d/ipv4_address" || return 1; ip=$R
    _read1 "$d/ipv4_port" || return 1; port=$R
    printf 'node %s %s %s %s\n' "$num" "${n//[![:graph:]]/?}" "$ip" "$port"
  done | sort -n -k2,2 || return 1
  for r in "$c"/heartbeat/*/; do
    [ -d "$r" ] || continue
    r=${r%/}; r=${r##*/}
    printf 'region %s\n' "${r//[![:graph:]]/?}"
  done | sort
}
if [ -d "$ROOT/sys/kernel/config/cluster/$CLUSTER" ]; then
  s=$(_configfs_text "$CLUSTER" | sha256sum) || _fail "the configuration of $CLUSTER in configfs cannot be read"
  printf 'configfs %s\n' "${s%% *}"
else
  printf 'configfs offline\n'
fi
_bounded 15 systemctl is-active o2cb.service
s=${OUT%%$'\n'*}
[ "$RC" != 124 ] || s=unknown
printf 'o2cb %s\n' "$(_safe "${s:-unknown}")"
D=$ROOT/sys/kernel/debug/o2hb
RX_NUMS='^[0-9]{1,3}( [0-9]{1,3}){0,254}$'
if [ -d "$D" ]; then
  for f in livenodes live_regions quorum_regions failed_regions; do
    v=; [ -r "$D/$f" ] && v=$(head -c 4096 "$D/$f" | tr -s '\n\t ' '   ')
    v=${v# }; v=${v% }
    [[ -z $v || $v =~ $RX_NUMS ]] || _fail "debugfs $f holds something else than numbers"
    printf 'hb %s %s\n' "$f" "$v"
  done
  for r in "$D"/*/; do
    [ -d "$r" ] || continue
    u=${r%/}; u=${u##*/}
    [[ $u =~ ^[0-9A-F]{32}$ ]] || continue
    v=; [ -r "${r}livenodes" ] && v=$(head -c 4096 "${r}livenodes" | tr -s '\n\t ' '   ')
    v=${v# }; v=${v% }
    [[ -z $v || $v =~ $RX_NUMS ]] || _fail "debugfs livenodes of $u holds something else than numbers"
    printf 'hbregion %s %s\n' "$u" "$v"
    i=()
    for a in num pinned elapsed_time_in_ms; do
      v=-
      if _read1 "${r}$a" && [[ $R =~ ^[0-9]{1,12}$ ]]; then v=$R; fi
      i+=("$v")
    done
    printf 'hbinfo %s %s %s %s\n' "$u" "${i[@]}"
  done
else
  printf 'hb unknown\n'
fi
# each region o2cb runs: the device and the process that write it, '-' where configfs has none yet
C=$ROOT/sys/kernel/config/cluster/$CLUSTER/heartbeat
if [ -d "$C" ]; then
  for r in "$C"/*/; do
    [ -d "$r" ] || continue
    u=${r%/}; u=${u##*/}
    [[ $u =~ ^[0-9A-F]{32}$ ]] || continue
    d=-; p=-
    if _read1 "${r}dev" && [[ $R =~ ^[A-Za-z0-9._-]{1,32}$ ]]; then d=$R; fi
    if _read1 "${r}pid" && [[ $R =~ ^[0-9]{1,10}$ ]]; then p=$R; fi
    printf 'cfg %s %s %s\n' "$u" "$d" "$p"
  done
fi
# the regions the next o2cb start brings up, in the order cluster.conf names them
CONF=$ROOT/etc/ocfs2/cluster.conf
if [[ -f $CONF && ! -L $CONF ]]; then
  n=0
  while IFS= read -r line || [ -n "$line" ]; do
    [[ $line =~ ^[[:space:]]*region[[:space:]]*= ]] || continue
    [[ $line =~ ^[[:space:]]*region[[:space:]]*=[[:space:]]*([0-9A-F]{32})[[:space:]]*$ ]] || _fail "cluster.conf names a region that is no UUID"
    n=$((n + 1))
    [ "$n" -le 32 ] || _fail "cluster.conf names more regions than o2cb takes"
    printf 'confregion %s\n' "${BASH_REMATCH[1]}"
  done < "$CONF"
fi
B=$ROOT/etc/pegaprox/ocfs2/bundle.conf
bv=; bs=
if [[ -f $B && ! -L $B ]]; then
  while IFS= read -r line || [ -n "$line" ]; do
    case $line in VERSION=*) bv=${line#VERSION=} ;; SHA256=*) bs=${line#SHA256=} ;; esac
  done < <(head -n 64 -- "$B")
fi
if [[ $bv =~ ^[0-9]{1,6}$ && $bs =~ ^[0-9a-f]{64}$ ]]; then printf 'bundle %s %s\n' "$bv" "$bs"; else printf 'bundle -\n'; fi
if [ -r "$ROOT/proc/self/mountinfo" ]; then
  m=0
  while IFS= read -r line; do
    rest=${line#* - }
    if [ "$rest" != "$line" ] && [ "${rest%% *}" = ocfs2 ]; then m=$((m + 1)); fi
  done < "$ROOT/proc/self/mountinfo"
  printf 'mounts %s\n' "$m"
else
  printf 'mounts unknown\n'
fi
NC=$ROOT/sys/kernel/debug/o2net/connected_nodes
if [ -r "$NC" ]; then
  v=$(head -c 4096 "$NC" | tr -s '\n\t ' '   ')
  v=${v# }; v=${v% }
  [[ -z $v || $v =~ $RX_NUMS ]] || _fail "debugfs connected_nodes holds something else than numbers"
  printf 'net %s\n' "$v"
else
  printf 'net unknown\n'
fi
_end ok 0
'''

_APT = r'''_key() {
  case $1 in
    ACTION) echo '^(simulate|install|hold|unhold|depends)$' ;;
    PACKAGES) echo "list:1:64:$RX_PKG" ;;
    *) return 1 ;;
  esac
}
APT_RUN=__APTRUN__
_doc
_need ACTION PACKAGES
IFS=, read -r -a PKGS <<< "${DOC[PACKAGES]}"
RX_UPGRADE='^Inst ([^ ]+) \[([^]]+)\] \(([^ ]+)'
RX_INSTALL='^Inst ([^ ]+) \(([^ ]+)'
RX_REMOVE='^Remv ([^ ]+)( \[([^]]+)\])?'
RX_DEP='^ *[|]?(Pre)?Depends: (.+)$'
RX_VIRTUAL='^<([a-z0-9][a-z0-9+.:-]{0,80})>$'
LOG=$ROOT/var/log/pegaprox-ocfs2-apt.log
RCF=$ROOT/run/pegaprox-ocfs2-apt.rc
PIDF=$ROOT/run/pegaprox-ocfs2-apt.pid
_v() { [[ $1 =~ ^[A-Za-z0-9.+~:_-]{1,64}$ ]] && printf '%s' "$1" || printf '?'; }
_p() { [[ $1 =~ ^[a-z0-9][a-z0-9+.:-]{0,80}$ ]] && printf '%s' "$1" || printf '?'; }
_requested() { local p; for p in "${PKGS[@]}"; do [ "$p" = "${1%%:*}" ] && return 0; done; return 1; }
# apt-get -s: one line per package it would install, upgrade or remove
OTHER=0
_simulate() {
  local line
  _bounded 150 apt-get -s -o Debug::NoLocking=true install --no-install-recommends -- "${PKGS[@]}"
  [ "$RC" = 0 ] || { printf '%s' "$OUT" | tail -n 20 | _log; _fail "apt-get -s ended with exit $RC"; }
  # a removal or upgrade past the part read would go unseen
  [ "$CUT" = 0 ] || _fail "apt-get -s printed more than this step reads"
  OTHER=0
  while IFS= read -r line; do
    if [[ $line =~ $RX_UPGRADE ]]; then
      printf 'upgrade %s %s %s\n' "$(_p "${BASH_REMATCH[1]}")" "$(_v "${BASH_REMATCH[2]}")" "$(_v "${BASH_REMATCH[3]}")"
      _requested "${BASH_REMATCH[1]}" || OTHER=1
    elif [[ $line =~ $RX_INSTALL ]]; then
      printf 'inst %s %s\n' "$(_p "${BASH_REMATCH[1]}")" "$(_v "${BASH_REMATCH[2]}")"
    elif [[ $line =~ $RX_REMOVE ]]; then
      printf 'remove %s %s\n' "$(_p "${BASH_REMATCH[1]}")" "$(_v "${BASH_REMATCH[3]:--}")"
      OTHER=1
    fi
  done <<< "$OUT"
}
_status() { dpkg-query -W -f='${Status} ${Version}' -- "$1" 2>/dev/null || true; }
# the pid of an install an earlier step started and that still runs: its shell wrote the pid
# file, has not written its exit code yet, and the process still goes by its name
EARLIER=
_earlier() {
  local pid='' cmd
  EARLIER=
  [ ! -s "$RCF" ] || return 1
  IFS= read -r pid 2>/dev/null < "$PIDF" || [ -n "$pid" ] || return 1
  [[ $pid =~ ^[0-9]{1,10}$ ]] && [ -r "$ROOT/proc/$pid/cmdline" ] || return 1
  cmd=$(tr '\0' '\n' < "$ROOT/proc/$pid/cmdline") || return 1
  [[ $'\n'$cmd$'\n' == *$'\npegaprox-ocfs2-apt\n'* ]] || return 1
  EARLIER=$pid
}
case ${DOC[ACTION]} in
  simulate)
    _simulate ;;
  install)
    # a second one would only fail on the lock of the first and write over its log
    if _earlier; then
      _fail "an apt-get install started before still runs (pid $EARLIER); /var/log/pegaprox-ocfs2-apt.log has its output, try again once it has ended"
    fi
    # what apt would do now, not what it would have done when the plan was made
    _simulate
    [ "$OTHER" = 0 ] || _refuse "installing would remove or upgrade other packages"
    mkdir -p -- "${LOG%/*}" "${RCF%/*}"
    rm -f -- "$RCF" "$PIDF"
    # on its own session with its output in a file: a cut SSH login does not cut dpkg short.
    # Its shell writes its pid first and runs under the name pegaprox-ocfs2-apt, so that a
    # later step can tell it still runs; it keeps none of the step's input or output open
    # shellcheck disable=SC2016 # the inner shell expands them, the values come as arguments
    setsid -f bash -c 'echo "$$" > "$3"; DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --no-remove -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -- "${@:4}" > "$1" 2>&1 < /dev/null; echo "$?" > "$2"' pegaprox-ocfs2-apt "$LOG" "$RCF" "$PIDF" "${PKGS[@]}" < /dev/null > /dev/null 2>&1
    stop=$((SECONDS + APT_RUN))
    until [ -s "$RCF" ]; do
      if [ "$SECONDS" -ge "$stop" ]; then
        pid=
        IFS= read -r pid 2>/dev/null < "$PIDF" || true
        [[ $pid =~ ^[0-9]{1,10}$ ]] || pid=unknown
        # never killed: dpkg cut short leaves the package database half done. The next
        # install refuses while this one runs
        _fail "apt-get still runs after ${APT_RUN}s (pid $pid), it is left to finish; /var/log/pegaprox-ocfs2-apt.log has its output"
      fi
      sleep 2
    done
    rc=$(head -c 8 "$RCF")
    if [ "$rc" != 0 ]; then
      tail -n 20 "$LOG" | _log
      _fail "apt-get install ended with exit $(_safe "$rc")"
    fi
    for p in "${PKGS[@]}"; do
      s=$(_status "$p")
      case $s in
        'install ok installed '*|'hold ok installed '*) printf 'installed %s %s\n' "$p" "$(_v "${s##* }")" ;;
        *) _fail "$p is not installed after apt-get install" ;;
      esac
    done ;;
  hold|unhold)
    _bounded 60 apt-mark "${DOC[ACTION]}" -- "${PKGS[@]}"
    [ "$RC" = 0 ] || _fail "apt-mark ${DOC[ACTION]} ended with exit $RC"
    _bounded 60 apt-mark showhold
    [ "$RC" = 0 ] || _fail "apt-mark showhold ended with exit $RC"
    [ "$CUT" = 0 ] || _fail "apt-mark showhold printed more than this step reads"
    for p in "${PKGS[@]}"; do
      if printf '%s' "$OUT" | grep -qxF -- "$p"; then
        [ "${DOC[ACTION]}" = hold ] || _fail "$p is still held"
        printf 'held %s\n' "$p"
      else
        [ "${DOC[ACTION]}" = unhold ] || _fail "$p is not held"
        printf 'unheld %s\n' "$p"
      fi
    done ;;
  depends)
    for p in "${PKGS[@]}"; do
      _bounded 60 apt-cache depends --important -- "$p"
      [ "$RC" = 0 ] || _fail "apt-cache depends $p ended with exit $RC"
      [ "$CUT" = 0 ] || _fail "apt-cache depends $p printed more than this step reads"
      while IFS= read -r line; do
        [[ $line =~ $RX_DEP ]] || continue
        d=${BASH_REMATCH[2]}
        if [[ $d =~ $RX_VIRTUAL ]]; then
          printf 'dep %s %s virtual\n' "$p" "${BASH_REMATCH[1]}"
        elif [[ $d =~ ^[a-z0-9][a-z0-9+.:-]{0,80}$ ]]; then
          case $(_status "$d") in
            *' ok installed '*) printf 'dep %s %s installed\n' "$p" "$d" ;;
            *) printf 'dep %s %s absent\n' "$p" "$d" ;;
          esac
        else
          _fail "apt-cache depends $p printed a dependency that is no package name"
        fi
      done <<< "$OUT"
    done ;;
esac
_end ok 0
'''

_USES = {
    'mkfs': ('rx_wwid', 'rx_cluster', 'dm', 'sb'),
    'superblock': ('rx_wwid', 'dm', 'sb'),
    'region': ('rx_wwid', 'rx_cluster', 'dm', 'sb'),
    'units': ('rx_storeid', 'sc'),
    'mount': ('rx_wwid', 'rx_storeid', 'sc', 'dm', 'mounted'),
    'probe': ('rx_storeid', 'mounted'),
    'verify': ('rx_cluster',),
    'apt': ('rx_pkg',),
}

_BODIES = {'mkfs': _MKFS, 'superblock': _SUPERBLOCK, 'region': _REGION, 'units': _UNITS, 'mount': _MOUNT,
           'probe': _PROBE, 'verify': _VERIFY, 'apt': _APT}


def _compose(step):
    body = _BODIES[step].replace('__BUDGET__', str(MKFS_CHECK_BUDGET)).replace('__RUN__', str(MKFS_RUN)) \
        .replace('__APTRUN__', str(APT_RUN))
    parts = ''.join(text for name, text in _PARTS.items() if name in _USES[step])
    return _FRAME.replace('__STEP__', step) + parts + body


SCRIPTS = {step: _compose(step) for step in STEPS}


def script(step):
    """The fixed text of a step."""
    if step not in SCRIPTS:
        _err(f'{step!r} is no OCFS2 step')
    return SCRIPTS[step]


# ---------------------------------------------------------------------------
# the documents
# ---------------------------------------------------------------------------

def _doc(step, pairs):
    lines = [f'pegaprox-ocfs2-step {step} {FORMAT}']
    for k, v in pairs:
        v = str(v)
        if '\n' in v or '\r' in v or len(v) > 8000:
            _err(f'{k} cannot go into a document')
        lines.append(f'{k}={v}')
    lines.append('end')
    return '\n'.join(lines) + '\n'


# A fan-out waits for a node at most nodejobs.BUDGET_MAX, 30 s over the command's deadline,
# and a job's node login may spend up to ocfs2_flows.COVER_LATE pushing its lease out first:
# a step's deadline leaves room for both
STEP_MAX = nodejobs.BUDGET_MAX - 45


def _call(step, pairs, timeout, values, limit=OUT_MAX):
    return Call(step, _doc(step, pairs), int(timeout), limit, values)


def _checked(fn, *args):
    try:
        return fn(*args)
    except F.Ocfs2FilesError as e:
        raise StepError(str(e)) from e


def mkfs_heartbeat(wwid, cluster, index, size_bytes):
    """Format heartbeat LUN number `index` (1-32) of the domain `cluster`, labelled
    <cluster>-hb<index>, if the node still sees it empty and `size_bytes` large."""
    wwid, cluster = _checked(F.check_wwid, wwid), _checked(F.check_name, cluster)
    if type(index) is not int or not 1 <= index <= S.REGIONS_MAX:
        _err(f'a heartbeat LUN is number 1 to {S.REGIONS_MAX}')
    size = _checked(F.check_size, size_bytes)
    label = f'{cluster}-hb{index}'
    return _call('mkfs', [('KIND', 'heartbeat'), ('WWID', wwid), ('CLUSTER', cluster), ('LABEL', label),
                          ('SIZE', size)], MKFS_TIMEOUT,
                 {'kind': 'heartbeat', 'wwid': wwid, 'cluster': cluster, 'label': label, 'size': size})


def mkfs_data(wwid, cluster, label, slots, size_bytes):
    """Format a data LUN with the shipped options (-b 4K -C 1M -T vmstore -J block64 -N
    <slots>) for the domain `cluster`."""
    wwid, cluster = _checked(F.check_wwid, wwid), _checked(F.check_name, cluster)
    label = _checked(F.check_label, label)
    if type(slots) is not int or not 1 <= slots <= S.SLOTS_MAX:
        _err(f'slots is 1 to {S.SLOTS_MAX}')
    size = _checked(F.check_size, size_bytes)
    return _call('mkfs', [('KIND', 'data'), ('WWID', wwid), ('CLUSTER', cluster), ('LABEL', label),
                          ('SIZE', size), ('SLOTS', slots)], MKFS_TIMEOUT,
                 {'kind': 'data', 'wwid': wwid, 'cluster': cluster, 'label': label, 'size': size, 'slots': slots})


def superblock(wwid):
    wwid = _checked(F.check_wwid, wwid)
    return _call('superblock', [('WWID', wwid)], 150, {'wwid': wwid})


def regions(cluster, wwids):
    """o2cb add-heartbeat for each of `wwids` (formatted heartbeat LUNs of `cluster`) in
    this order, then o2cb heartbeat-mode global."""
    cluster = _checked(F.check_name, cluster)
    ws = [_checked(F.check_wwid, w) for w in wwids or ()]
    if not 1 <= len(ws) <= S.REGIONS_MAX or len(set(ws)) != len(ws):
        _err(f'1 to {S.REGIONS_MAX} heartbeat LUNs, each once')
    # per LUN the superblock read (20 s) and add-heartbeat (60 s), then heartbeat-mode (60 s)
    return _call('region', [('CLUSTER', cluster), ('WWIDS', ','.join(ws))], 90 + 80 * len(ws),
                 {'cluster': cluster, 'wwids': ws})


def _action(a):
    if isinstance(a, (tuple, list)) and len(a) == 2:
        a = f'{a[0]}:{a[1]}'
    if not isinstance(a, str):
        _err('a unit action is a string or (verb, unit)')
    if a in PLAIN_ACTIONS:
        return a
    verb, sep, unit = a.partition(':')
    if not sep or verb not in UNIT_VERBS:
        _err(f'{a!r} is no unit action')
    if unit.startswith('pegaprox-ocfs2@') and unit.endswith('.service'):
        _checked(F.check_storeid, unit[len('pegaprox-ocfs2@'):-len('.service')])
    elif unit not in UNITS:
        _err(f'{unit!r} is no unit the OCFS2 steps touch')
    if (verb in ('mask', 'unmask')) != (unit == 'ocfs2.service'):
        _err('ocfs2.service is only ever masked or unmasked, and nothing else is')
    if verb in ('stop', 'restart') and unit == 'o2cb.service':
        _err('o2cb stops through o2cb-stop only')
    return a


def _budget(a):
    if a == 'o2cb-stop':
        return O2CB_STOP_BUDGET
    if a == 'ha-maint-release':
        return HA_RELEASE_BUDGET
    if a == 'units-restore':
        return UNITS_RESTORE_BUDGET
    return 310 if a.split(':')[0] in SLOW_ACTIONS else 70


def units(actions):
    """systemctl actions, run in order, the first failure stops the rest: 'daemon-reload',
    'sysctl' (keeps panic_on_oops and panic as they were the first time, then applies
    /etc/sysctl.d/90-pegaprox-ocfs2.conf), 'sysctl-restore' (sets the kept values back),
    'units-keep' (notes in UNITS_KEPT, the first time only, o2cb.service's unit file state
    and whether ocfs2.service is masked), 'units-restore' (enables o2cb.service where it
    was enabled and disables it where it was not, masks ocfs2.service where it was masked
    and unmasks it elsewhere, then drops the note; it never starts or stops a unit, and with
    nothing noted it only unmasks ocfs2.service and answers "nothing kept"), 'o2cb-stop'
    (refused while any OCFS2 is mounted; takes the drop-in aside, reloads, stops, puts it
    back if o2cb does not stop), 'o2cb-dropin-restore', 'o2cb-dropin-discard', 'leave-hold'
    (writes MAINT_MARKER with the time: the node left its domain), 'leave-release' (removes
    it), 'ha-maint-release' (lifts the HA maintenance the gate asked for, when HA_MARKER says
    it did), or '<verb>:<unit>' / (verb, unit) with verb in UNIT_VERBS and unit in UNITS or
    pegaprox-ocfs2@<storeid>.service. A stop or restart of the SAN unit is refused on the node
    while o2cb runs."""
    acts = [_action(a) for a in actions or ()]
    if not 1 <= len(acts) <= 32:
        _err('1 to 32 unit actions')
    timeout = 30 + sum(_budget(a) for a in acts)
    return _call('units', [('ACTIONS', ','.join(acts))], min(timeout, STEP_MAX), {'actions': acts})


def mount(storeid):
    sid = _checked(F.check_storeid, storeid)
    return _call('mount', [('ACTION', 'mount'), ('STOREID', sid)], 380, {'action': 'mount', 'storeid': sid})


def unmount(storeid):
    sid = _checked(F.check_storeid, storeid)
    return _call('mount', [('ACTION', 'unmount'), ('STOREID', sid)], 300, {'action': 'unmount', 'storeid': sid})


def probe(storeid, io_uring=True):
    sid = _checked(F.check_storeid, storeid)
    return _call('probe', [('STOREID', sid), ('IO_URING', 1 if io_uring else 0)], 120,
                 {'storeid': sid, 'io_uring': bool(io_uring)})


def verify(cluster):
    cluster = _checked(F.check_name, cluster)
    return _call('verify', [('CLUSTER', cluster)], 60, {'cluster': cluster})


def apt(action, packages):
    """apt on the node: 'simulate' (apt-get -s), 'install' (simulates again and refuses when
    apt would remove a package or upgrade one that was not asked for), 'hold', 'unhold',
    'depends' (the Depends and PreDepends of each)."""
    if action not in APT_ACTIONS:
        _err(f'{action!r} is no apt action of the OCFS2 steps')
    pkgs = [_checked(F.check_package, p) for p in packages or ()]
    if not 1 <= len(pkgs) <= 64 or len(set(pkgs)) != len(pkgs):
        _err('1 to 64 packages, each once')
    timeout = {'simulate': 180, 'install': APT_RUN + 200, 'hold': 150, 'unhold': 150, 'depends': 70 * len(pkgs) + 30}
    return _call('apt', [('ACTION', action), ('PACKAGES', ','.join(pkgs))], min(timeout[action], STEP_MAX),
                 {'action': action, 'packages': pkgs}, limit=512 * 1024)


# ---------------------------------------------------------------------------
# the answers
# ---------------------------------------------------------------------------

_SAFE = r'[\x20-\x7e]'
_COMMON = {
    'log': re.compile(rf'^log ({_SAFE}{{0,300}})$'),
    'refused': re.compile(rf'^refused ({_SAFE}{{1,800}})$'),
    'failed': re.compile(rf'^failed ({_SAFE}{{1,800}})$'),
}
_W = r'[0-9A-Za-z][0-9A-Za-z._:-]{1,127}'
_U = r'[0-9A-F]{32}'
_SHA = r'[0-9a-f]{64}'
_SID = r'[A-Za-z][A-Za-z0-9_.-]{0,62}[A-Za-z0-9]'
_SB = rf'([a-z0-9]{{1,16}}) ([A-Za-z0-9_.-]{{1,16}}) (G|-) ({_U})( {_SAFE}{{0,64}})?'
_LINES = {
    'mkfs': {
        'dev': re.compile(r'^dev (dm-[0-9]{1,6}) ([0-9]{1,19})$'),
        'hit': re.compile(rf'^hit (holder|partition|mounted|swap|lvm-pv|signature|head|tail)( {_SAFE}{{0,300}})?$'),
        'mkfs': re.compile(r'^mkfs (start|rc ([0-9]{1,3}))$'),
        'sb': re.compile(rf'^sb {_SB}$'),
    },
    'superblock': {
        'nodev': re.compile(r'^nodev$'),
        'dev': re.compile(r'^dev (dm-[0-9]{1,6}) ([0-9]{1,19})$'),
        'nosb': re.compile(r'^nosb$'),
        'sb': re.compile(rf'^sb {_SB}$'),
        'mountedon': re.compile(rf'^mountedon (-|{_SAFE}{{1,300}})$'),
        'geometry': re.compile(r'^geometry ([0-9]{1,8}) ([0-9]{1,8}) ([0-9]{1,3})$'),
        'features': re.compile(r'^features ([a-z0-9-]{1,40}(?: [a-z0-9-]{1,40}){0,63})$'),
        'clusters': re.compile(r'^clusters ([0-9]{1,12})$'),
        'unknown': re.compile(r'^unknown (mountedon|geometry|features|clusters)$'),
    },
    'region': {
        'region': re.compile(rf'^region ({_W}) ({_U}) (added|present)$'),
        'mode': re.compile(r'^mode global$'),
        'conf': re.compile(rf'^conf ({_SHA})$'),
    },
    'units': {
        'done': re.compile(rf'^done ([A-Za-z0-9@._:-]{{1,120}}) ({_SAFE}{{0,300}})$'),
        'fail': re.compile(rf'^fail ([A-Za-z0-9@._:-]{{1,120}}) ({_SAFE}{{0,300}})$'),
        'skipped': re.compile(r'^skipped ([A-Za-z0-9@._:-]{1,120})$'),
    },
    'mount': {
        'mounted': re.compile(rf'^mounted ({_SID})( already)?$'),
        'unmounted': re.compile(rf'^unmounted ({_SID})( already)?$'),
        'user': re.compile(rf'^user ([0-9]{{1,10}}) ({_SAFE}{{1,300}})$'),
        'busy': re.compile(rf'^busy ({_SID})$'),
    },
    'probe': {
        'odirect': re.compile(r'^odirect (ok|failed|hanging)$'),
        'uring': re.compile(r'^uring (ok|eio|failed|hanging|unavailable|skipped)$'),
    },
    'verify': {
        'file': re.compile(rf'^file (cluster\.conf|o2cb) ({_SHA}|absent|link)$'),
        'configfs': re.compile(rf'^configfs ({_SHA}|offline)$'),
        'o2cb': re.compile(r'^o2cb ([a-z-]{1,20})$'),
        'hb': re.compile(r'^hb (?:(livenodes|live_regions|quorum_regions|failed_regions) ?([0-9 ]{0,1100})|unknown)$'),
        'hbregion': re.compile(rf'^hbregion ({_U}) ?([0-9 ]{{0,1100}})$'),
        'hbinfo': re.compile(rf'^hbinfo ({_U}) ([0-9]{{1,12}}|-) ([0-9]{{1,12}}|-) ([0-9]{{1,12}}|-)$'),
        'cfg': re.compile(rf'^cfg ({_U}) ([A-Za-z0-9._-]{{1,32}}|-) ([0-9]{{1,10}}|-)$'),
        'confregion': re.compile(rf'^confregion ({_U})$'),
        'bundle': re.compile(rf'^bundle (?:([0-9]{{1,6}}) ({_SHA})|-)$'),
        'mounts': re.compile(r'^mounts ([0-9]{1,6}|unknown)$'),
        'net': re.compile(r'^net (?:(unknown)|([0-9 ]{0,1100}))$'),
    },
    'apt': {
        'inst': re.compile(r'^inst (\S{1,81}) (\S{1,64})$'),
        'upgrade': re.compile(r'^upgrade (\S{1,81}) (\S{1,64}) (\S{1,64})$'),
        'remove': re.compile(r'^remove (\S{1,81}) (\S{1,64})$'),
        'installed': re.compile(r'^installed ([a-z0-9][a-z0-9+.-]{0,63}) (\S{1,64})$'),
        'held': re.compile(r'^held ([a-z0-9][a-z0-9+.-]{0,63})$'),
        'unheld': re.compile(r'^unheld ([a-z0-9][a-z0-9+.-]{0,63})$'),
        'dep': re.compile(r'^dep ([a-z0-9][a-z0-9+.-]{0,63}) ([a-z0-9][a-z0-9+.:-]{0,80}) (installed|absent|virtual)$'),
    },
}


class _Odd(ValueError):
    pass


def _ints(text):
    return [int(x) for x in text.split()] if text and text.strip() else []


def _blank(call, error, status=None):
    return {'step': call.step, 'ok': False, 'status': status, 'error': error, 'log': []}


def _frame(step, rc, out, err):
    """(status, [(verb, match)], log, None) of a whole answer, or (None, None, None, error)."""
    if type(rc) is not int:
        return None, None, None, 'the step gave no exit status'
    if rc == 124:
        return None, None, None, 'the step did not finish in time'
    if rc == 255:
        return None, None, None, 'the SSH login broke off during the step'
    header = f'~~pp-ocfs2-step {step} {FORMAT}'
    lines = str(out or '').split('\n')
    starts = [i for i, ln in enumerate(lines) if ln.rstrip('\r') == header]
    if not starts:
        said = nodejobs.short(err, 200)
        return None, None, None, f'the step did not start (exit code {rc})' + (f': {said}' if said else '')
    body = lines[starts[-1] + 1:]
    while body and not body[-1].strip():
        body.pop()
    m = re.match(rf'^~~end pp-ocfs2-step {re.escape(step)} (ok|refused|failed)$', body[-1]) if body else None
    if not m:
        return None, None, None, 'the step did not come to its end'
    status = m.group(1)
    if (status == 'ok') != (rc == 0):
        return None, None, None, f'the step ended {status} with exit code {rc}'
    got, log = [], []
    for line in body[:-1]:
        verb = line.split(' ', 1)[0]
        rx = _COMMON.get(verb) or _LINES[step].get(verb)
        mm = rx.match(line) if rx else None
        if not mm:
            return None, None, None, 'a line of the answer is none this step prints'
        if verb == 'log':
            log.append(mm.group(1))
        else:
            got.append((verb, mm))
    return status, got, log, None


def parse(call, rc, out, err=''):
    """The answer of `call` read strictly; see the module text for the result."""
    status, got, log, error = _frame(call.step, rc, out, err)
    if error:
        res = _blank(call, error)
        if call.step == 'mkfs':
            # with no answer to tell, mkfs may have run: unknown, never "not formatted"
            res.update(device=None, hits=[], started=None, mkfs_rc=None, sb=None, formatted=None)
        return res
    res = {'step': call.step, 'ok': False, 'status': status, 'error': None, 'log': log}
    problems = [m.group(1) for v, m in got if v in ('refused', 'failed')]
    try:
        _PARSE[call.step](call, res, [(v, m) for v, m in got if v not in ('refused', 'failed')])
    except _Odd as e:
        res.pop('_complete', None)
        res.pop('_why', None)
        res['error'] = f'the answer does not add up ({e})'
        return res
    if status != 'ok':
        res['error'] = problems[0] if problems else (res.get('error') or f'the step ended {status}')
        res.pop('_complete', None)
        res.pop('_why', None)
        return res
    if problems:
        res['error'] = problems[0]
        return res
    res['ok'] = res.pop('_complete', False)
    if not res['ok'] and not res['error']:
        res['error'] = res.pop('_why', None) or 'the answer lacks a part'
    res.pop('_why', None)
    return res


def _sb(m):
    label = (m.group(5) or '').strip()
    return {'stack': m.group(1), 'cluster': m.group(2), 'global': m.group(3) == 'G', 'uuid': m.group(4),
            'label': None if label in ('', '-') else label}


def _p_mkfs(call, res, got):
    res.update(device=None, size_bytes=None, hits=[], started=False, mkfs_rc=None, sb=None, formatted=None)
    for v, m in got:
        if v == 'dev':
            res['device'], res['size_bytes'] = m.group(1), int(m.group(2))
        elif v == 'hit':
            res['hits'].append((m.group(1) + (m.group(2) or '')).strip())
        elif v == 'mkfs' and m.group(1) == 'start':
            res['started'] = True
        elif v == 'mkfs':
            res['mkfs_rc'] = int(m.group(2))
        elif v == 'sb':
            res['sb'] = _sb(m)
    # formatted: False only where the script says mkfs never ran, None where it may have
    if not res['started']:
        if res['status'] == 'ok':
            raise _Odd('it ended ok without formatting')
        res['formatted'] = False
        return
    if res['status'] == 'refused' or res['hits']:
        raise _Odd('mkfs ran in spite of a refusal')
    if res['status'] != 'ok':
        return
    v, sb = call.values, res['sb']
    if res['mkfs_rc'] != 0:
        raise _Odd('it ended ok after mkfs failed')
    res['formatted'] = True
    res['_complete'] = bool(sb and sb['stack'] == 'o2cb' and sb['global'] and sb['cluster'] == v['cluster']
                            and sb['label'] == v['label'] and res['size_bytes'] == v['size'])
    res['_why'] = 'the new filesystem reads back other than asked for'


def _p_superblock(call, res, got):
    res.update(present=None, device=None, size_bytes=None, fs=None, mounted_on=None, block_size=None,
               cluster_size=None, slots=None, clusters=None, fs_size_bytes=None, features=None)
    seen = [v for v, _m in got]
    for v, m in got:
        if v == 'nodev':
            res['present'] = False
        elif v == 'dev':
            res['present'], res['device'], res['size_bytes'] = True, m.group(1), int(m.group(2))
        elif v == 'nosb':
            res['fs'] = False
        elif v == 'sb':
            res['fs'] = _sb(m)
        elif v == 'mountedon':
            res['mounted_on'] = [] if m.group(1) == '-' else [n.strip() for n in m.group(1).split(',') if n.strip()]
        elif v == 'geometry':
            res['block_size'], res['cluster_size'], res['slots'] = (int(m.group(i)) for i in (1, 2, 3))
        elif v == 'clusters':
            res['clusters'] = int(m.group(1))
        elif v == 'features':
            if len(m.group(1)) > 512:
                raise _Odd('the feature list is longer than a superblock holds')
            res['features'] = m.group(1)
    if res['clusters'] is not None and res['cluster_size']:
        res['fs_size_bytes'] = res['clusters'] * res['cluster_size']
    if res['fs'] is False:
        res['fs'] = None
        res['_complete'] = seen == ['dev', 'nosb']
    elif res['present'] is False:
        res['_complete'] = seen == ['nodev']
    else:
        # each fact once, in the order the script tells them; "unknown <fact>" stands for its own
        facts = [m.group(1) if v == 'unknown' else v for v, m in got]
        res['_complete'] = facts == ['dev', 'sb', 'mountedon', 'geometry', 'features', 'clusters']
    res['_why'] = 'the answer lacks a part of what is on the LUN'


def _p_region(call, res, got):
    res.update(regions=[], conf_sha256=None, mode=None)
    for v, m in got:
        if v == 'region':
            res['regions'].append({'wwid': m.group(1), 'uuid': m.group(2), 'added': m.group(3) == 'added'})
        elif v == 'mode':
            res['mode'] = 'global'
        elif v == 'conf':
            res['conf_sha256'] = m.group(1)
    res['_complete'] = [r['wwid'] for r in res['regions']] == call.values['wwids'] and res['mode'] == 'global' \
        and res['conf_sha256'] is not None
    res['_why'] = 'not every heartbeat LUN was answered for'


def _p_units(call, res, got):
    res['actions'] = []
    for v, m in got:
        res['actions'].append({'action': m.group(1), 'result': v,
                               'detail': m.group(2) if v in ('done', 'fail') else ''})
    names = [a['action'] for a in res['actions']]
    if names != call.values['actions']:
        raise _Odd('the actions answered are not the ones sent')
    failed = [a for a in res['actions'] if a['result'] == 'fail']
    if failed:
        res['error'] = f"{failed[0]['action']}: {failed[0]['detail']}"
    res['_complete'] = all(a['result'] == 'done' for a in res['actions'])


def _p_mount(call, res, got):
    res.update(mounted=None, already=False, busy=False, users=[])
    sid = call.values['storeid']
    for v, m in got:
        if v in ('mounted', 'unmounted', 'busy') and m.group(1) != sid:
            raise _Odd('the answer is for another datastore')
        if v == 'mounted':
            res['mounted'], res['already'] = True, bool(m.group(2))
        elif v == 'unmounted':
            res['mounted'], res['already'] = False, bool(m.group(2))
        elif v == 'busy':
            res['busy'], res['mounted'] = True, True
        elif v == 'user':
            parts = m.group(2).split(' ', 2)
            res['users'].append({'pid': int(m.group(1)), 'user': parts[0], 'access': parts[1] if len(parts) > 1 else '',
                                 'command': parts[2] if len(parts) > 2 else ''})
    if res['busy']:
        names = ', '.join(f"{u['command']} ({u['pid']}, {u['user']})" for u in res['users'][:10])
        res['error'] = f'{sid} is busy' + (f': {names}' if names else '')
    want = call.values['action'] == 'mount'
    res['_complete'] = res['mounted'] is want and not res['busy']


def _p_probe(call, res, got):
    res.update(odirect=None, io_uring=None)
    for v, m in got:
        res['odirect' if v == 'odirect' else 'io_uring'] = m.group(1)
    if res['status'] == 'ok' and (res['odirect'] != 'ok' or res['io_uring'] is None):
        raise _Odd('it ended ok without both probe results')
    res['_complete'] = res['status'] == 'ok'


def _opt(text):
    return None if text in (None, '-') else int(text)


def _p_verify(call, res, got):
    res.update(cluster_conf=None, o2cb_defaults=None, configfs=None, online=None, o2cb=None, heartbeat=None,
               hbregions={}, hbinfo={}, cfg={}, hbdevs={}, confregions=[], bundle=None, mounts=None, connected=None)
    files = {}
    hb = {}
    told = collections.Counter()
    for v, m in got:
        # every fact once: a second one would overwrite the first unseen
        key = (v, m.group(1)) if v in ('file', 'hb', 'hbregion', 'hbinfo', 'cfg', 'confregion') else (v,)
        told[key] += 1
        if told[key] > 1:
            raise _Odd(f'{" ".join(k for k in key if k)} is there twice')
        if v == 'file':
            files[m.group(1)] = m.group(2)
        elif v == 'configfs':
            res['online'] = m.group(1) != 'offline'
            res['configfs'] = m.group(1) if res['online'] else None
        elif v == 'o2cb':
            res['o2cb'] = m.group(1)
        elif v == 'hb' and m.group(1):
            hb[m.group(1)] = _ints(m.group(2))
        elif v == 'hbregion':
            res['hbregions'][m.group(1)] = _ints(m.group(2))
        elif v == 'hbinfo':
            res['hbinfo'][m.group(1)] = {'num': _opt(m.group(2)), 'pinned': _opt(m.group(3)),
                                         'elapsed_ms': _opt(m.group(4))}
        elif v == 'cfg':
            dev = None if m.group(2) == '-' else m.group(2)
            res['cfg'][m.group(1)] = {'dev': dev, 'pid': _opt(m.group(3))}
            res['hbdevs'][m.group(1)] = dev
        elif v == 'confregion':
            if len(res['confregions']) >= S.REGIONS_MAX:
                raise _Odd('cluster.conf names more regions than o2cb takes')
            res['confregions'].append(m.group(1))
        elif v == 'bundle':
            res['bundle'] = {'version': int(m.group(1)), 'sha256': m.group(2)} if m.group(1) else None
        elif v == 'mounts':
            res['mounts'] = None if m.group(1) == 'unknown' else int(m.group(1))
        elif v == 'net':
            res['connected'] = None if m.group(1) else _ints(m.group(2))
    for key, name in (('cluster_conf', 'cluster.conf'), ('o2cb_defaults', 'o2cb')):
        val = files.get(name)
        res[key] = val if val and len(val) == 64 else None
    # the heartbeat is either "hb unknown" alone or all four of its facts
    unknown = told[('hb', None)] == 1
    if unknown and (hb or res['hbregions'] or res['hbinfo']):
        raise _Odd('the heartbeat is unknown and told at once')
    if set(res['hbinfo']) - set(res['hbregions']):
        raise _Odd('a region of the heartbeat is told only in part')
    if hb and set(hb) != {'livenodes', 'live_regions', 'quorum_regions', 'failed_regions'}:
        raise _Odd('the heartbeat is only partly there')
    res['heartbeat'] = hb if hb else None
    res['_complete'] = set(files) == {'cluster.conf', 'o2cb'} and res['online'] is not None \
        and res['o2cb'] is not None and (unknown or bool(hb)) \
        and all(told[(k,)] == 1 for k in ('bundle', 'mounts', 'net'))
    res['_why'] = 'the answer lacks a part of the domain state'


def _p_apt(call, res, got):
    res.update(install=[], upgrade=[], remove=[], installed=[], held=[], unheld=[], depends=[])
    for v, m in got:
        if v == 'inst':
            res['install'].append({'package': m.group(1), 'version': m.group(2)})
        elif v == 'upgrade':
            res['upgrade'].append({'package': m.group(1), 'from': m.group(2), 'to': m.group(3)})
        elif v == 'remove':
            res['remove'].append({'package': m.group(1), 'version': m.group(2)})
        elif v == 'installed':
            res['installed'].append({'package': m.group(1), 'version': m.group(2)})
        elif v in ('held', 'unheld'):
            res[v].append(m.group(1))
        elif v == 'dep':
            res['depends'].append({'package': m.group(1), 'name': m.group(2), 'state': m.group(3)})
    action, pkgs = call.values['action'], call.values['packages']
    res['_complete'] = {
        'simulate': True,
        'install': [i['package'] for i in res['installed']] == pkgs and not res['remove'],
        'hold': res['held'] == pkgs,
        'unhold': res['unheld'] == pkgs,
        'depends': True,
    }[action]
    res['_why'] = f'apt {action} did not answer for every package'


_PARSE = {'mkfs': _p_mkfs, 'superblock': _p_superblock, 'region': _p_region, 'units': _p_units, 'mount': _p_mount,
          'probe': _p_probe, 'verify': _p_verify, 'apt': _p_apt}


def run(shell, call):
    """Send `call` to the node behind `shell` (a NodeShell or anything with its run()) and
    read the answer. Never raises for the node's sake."""
    if not isinstance(call, Call) or call.step not in SCRIPTS:
        _err('that is no OCFS2 step call')
    try:
        rc, out, err = shell.run(SCRIPTS[call.step], data=call.data, timeout=call.timeout, limit=call.limit)
    except Exception as e:
        return parse(call, None, '', f'{type(e).__name__}')
    return parse(call, rc, out, err)
