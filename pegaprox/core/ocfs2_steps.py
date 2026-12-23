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
  region      adds regions by WWID or removes them by UUID with o2cb, and with ONLINE brings
              the running cluster to the new set (o2cb.init online). Neither exit code says
              anything: before the online every region cluster.conf keeps must be on a map
              of this node, a region o2cb holds (pinned) is never removed, and afterwards
              what runs is compared with what ran: a region lost on the way fails the step,
              one the kernel kept goes back into cluster.conf by its UUID and fails it too
  units       systemctl actions from a fixed list, o2cb's stop through a runtime drop-in;
              the panic settings and the unit states of o2cb and ocfs2.service noted
              before the first domain and set back by a teardown; the marker that holds a
              node out of its domain for maintenance, and lifting the HA maintenance the
              gate asked for. The SAN unit is never stopped under a running o2cb
  mount       one datastore's unit started or stopped; never umount -l or -f, never a kill:
              a busy mount aborts with the processes that use it. Only the filesystem on
              the map of the LUN the datastore's conf names counts as the datastore; another
              one at the mountpoint fails the step and stays mounted. Its write barriers
              switched on a live mount (mount -o remount,barrier=N), which never unmounts;
              a datastore that is not mounted or mounted read-only is left as it is. A
              remount that outlives its step is never killed: the step says it still runs,
              and its lock keeps another one off the node until it has ended
  probe       O_DIRECT write and read on a datastore, and the io_uring growth test, which
              reports and never fails the step
  verify      the sha256 of cluster.conf and /etc/default/o2cb, the cluster in configfs as
              canonical text (ocfs2_files.configfs_text), the heartbeat in debugfs with each
              region's number, pin and age, the device and process of each region in
              configfs, the regions cluster.conf names in its order, the stamp of the node
              scripts, the OCFS2 mounts and the o2net peers
  apt         apt-get -s, install (which simulates again and refuses removals and upgrades
              of other packages), apt-mark hold and unhold, apt-cache depends
  clone       the images of a stopped VM reflinked into the directory of the empty VM
              PegaProx made for a fast clone, under the source's config lock and only while
              both configs are the ones read; what it made goes again when it fails
  locks       reads only: the oldest lock waiters of one datastore on the node, the path of
              each inode and the master and queues of each lock (debugfs.ocfs2 findpath and
              dlm_locks), or the queues of named locks on their master
  subdisk     a new qcow2 image of a VM on a datastore, made with 128 KiB clusters and
              subclusters (qemu-img create, which the PVE API cannot ask for), under a
              temporary name, read back and linked into place; never over a file that is there
  vmguard     the hookscript of the VM start guard on VMs of the node: the snippet onto the
              datastore through the node's guard (ocfs2-vmlock snippet), then qm set
              --hookscript with the digest of the config read, only on a VM whose hookscript
              is still the one PegaProx read (none, or the guard's on another datastore), and
              read back. Only root may set a hookscript, so the API token cannot

Builders return a Call; run(shell, call) sends it and parse(call, rc, out, err) reads the
answer: {'step', 'ok', 'status', 'error', 'log', ...}. ok is True only for a whole answer
that says the step did all of it. A cut answer, an exit that is not 0, a line the step does
not print, a missing end line: ok False with the reason, never "nothing found".
"""

import collections
import re

from pegaprox.core import nodejobs
from pegaprox.core import ocfs2_files as F
from pegaprox.core import ocfs2_probe as P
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

STEPS = ('mkfs', 'superblock', 'region', 'units', 'mount', 'probe', 'verify', 'apt', 'member', 'slotwatch',
         'san-setup', 'reach', 'grow', 'clone', 'locks', 'fsck', 'slots', 'subdisk', 'kernel', 'kq', 'vmguard')

UNITS = ('o2cb.service', 'ocfs2.service', 'pegaprox-ocfs2-san.service', 'pegaprox-ocfs2-gate.service',
         'pegaprox-ocfs2-retry.timer', 'pegaprox-ocfs2-retry.service', 'pegaprox-ocfs2-hbwatch.service',
         'pegaprox-ocfs2-trim.timer', 'pegaprox-ocfs2-trim.service', 'pegaprox-ocfs2-jfence.service',
         'pegaprox-ocfs2-vmlock.timer', 'pegaprox-ocfs2-vmlock.service')
UNIT_VERBS = ('enable', 'enable-now', 'disable', 'start', 'stop', 'restart', 'mask', 'unmask', 'trigger')
PLAIN_ACTIONS = ('daemon-reload', 'sysctl', 'sysctl-restore', 'units-keep', 'units-restore', 'o2cb-stop', 'o2cb-start',
                 'o2cb-dropin-restore', 'o2cb-dropin-discard', 'leave-hold', 'leave-release', 'ha-maint-release',
                 'state-discard', 'san-start')
SLOW_ACTIONS = ('start', 'restart', 'enable-now', 'o2cb-stop')
# o2cb-stop waits for a reload, the stop and, when o2cb stays up, a second reload
O2CB_STOP_BUDGET = 60 + 300 + 60 + 10
# units-restore: a mask or unmask, then perhaps an enable or a disable, 60 s each
UNITS_RESTORE_BUDGET = 60 + 60 + 20
# MK Dec 2026 - the node state PegaProx keeps on a node, in a directory of its own that root
# alone can change (root:root 0755, the installer makes it). Up to node bundle 12 it lay in
# /var/lib/pegaprox, which the PegaProx package gives its service user: on a node that runs the
# package too, that user could put a link where root writes a file, or a file where root reads
# one. The installer moves what is there once; a step reads the old place only while root
# alone can change it
STATE_DIR = '/var/lib/pegaprox-ocfs2'
OLD_STATE_DIR = '/var/lib/pegaprox'
# where units-keep notes o2cb.service and ocfs2.service as they were before the first domain
UNITS_KEPT = f'{STATE_DIR}/ocfs2-units-before'
# leave-hold writes it and the node scripts start and mount nothing while it is there; in
# /run, so a reboot clears it
MAINT_MARKER = '/run/pegaprox/ocfs2-maint'
# the gate's note that it asked HA for maintenance; ha-maint-release lifts that maintenance
HA_MARKER = f'{STATE_DIR}/ocfs2-ha-maint'
# what the node scripts and steps keep for the status and their own next run; state-discard
# takes it off a node the domain leaves. The logs and the SAN note stay, as the packages and
# the iSCSI records they tell of do
# the marker of the journal fence goes too: a later domain would report that fence as its own
JFENCE_MARKER = f'{STATE_DIR}/ocfs2-jfence.marker'
STATE_FILES = (f'{STATE_DIR}/ocfs2-trim/<storeid>.state', f'{STATE_DIR}/ocfs2-fsck-<storeid>.result',
               '/run/pegaprox-ocfs2/hbwatch', '/run/pegaprox-ocfs2-retry.stamp', MAINT_MARKER,
               '/run/pegaprox-ocfs2-apt.rc', '/run/pegaprox-ocfs2-apt.pid', JFENCE_MARKER)
KEPT_RECORDS = (f'{STATE_DIR}/ocfs2-san-added', '/var/log/pegaprox/ocfs2-fsck-<storeid>.log',
                '/var/log/pegaprox-ocfs2-apt.log')
# ha-manager gets 30 s, the marker and the answer the rest
HA_RELEASE_BUDGET = 50
APT_ACTIONS = ('simulate', 'install', 'hold', 'unhold', 'depends')
# the live lock read: one volume, so more of it than a health look takes for all of them
LOCK_ACTIONS = ('waiters', 'owners')
LOCKS_EXPLAIN_MAX = 32 * 1024 * 1024
LOCK_WAITERS_EXPLAIN = 8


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
    ('rx_kver', r'''RX_KVER='^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}-[0-9]{1,6}-pve$'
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
    ('state', r'''# the node state of PegaProx (STATE_DIR, node bundle 13): a file is written only into a
# directory that root alone can change, and so can every directory above it, and read only
# from one. On a node whose installer has not moved it yet, the same name in /var/lib/pegaprox
# counts while root alone can change that
STATE=$ROOT/var/lib/pegaprox-ocfs2
OLD_STATE=$ROOT/var/lib/pegaprox
# each directory from the root down to $1 one and no link, root's, not writable by group or
# others. Under a test root its owner stands for root, and the directories above that root
# are not looked at
# shellcheck disable=SC2317,SC2329 # a step that reads no state leaves it be
_root_only() {
  local cur=$ROOT owner=0 part how
  local -a parts
  if [ -n "$ROOT" ]; then owner=$(stat -c %u -- "$ROOT" 2>/dev/null) || return 1; fi
  IFS=/ read -r -a parts <<< "${1#"$ROOT"}"
  for part in "${parts[@]}"; do
    [ -n "$part" ] || continue
    cur=$cur/$part
    if [ -L "$cur" ] || [ ! -d "$cur" ]; then return 1; fi
    how=$(stat -c '%u %a' -- "$cur" 2>/dev/null) || return 1
    if [ "${how%% *}" != "$owner" ] || [ $((8#${how#* } & 8#022)) -ne 0 ]; then return 1; fi
  done
}
# the nearest directory of $1 that is there, or a link on the way, passes _root_only before
# mkdir -p makes the rest below it, so no directory is made through a link another user put
# there. A file in the way is left to mkdir -p, which makes nothing past it
# shellcheck disable=SC2317,SC2329 # a step that writes no state leaves it be
_root_only_up() {
  local d=$1
  while [ "$d" != "$ROOT" ] && [ ! -L "$d" ] && [ ! -d "$d" ] && [ "${d%/*}" != "$d" ]; do d=${d%/*}; done
  [ "$d" = "$ROOT" ] || _root_only "$d"
}
# AT: where the node keeps $1, a path in the state directory: there, or else the same name in
# /var/lib/pegaprox while root alone can change that; empty for none. UNSAFE: $1 is there, but
# in a directory another user can change, which is no state either and wants a look
AT=
UNSAFE=
# shellcheck disable=SC2317,SC2329,SC2034 # a step that only reads leaves UNSAFE be
_at() {
  local o=$OLD_STATE${1#"$STATE"}
  AT=; UNSAFE=
  if [ -e "$1" ] || [ -L "$1" ]; then
    if _root_only "${1%/*}"; then AT=$1; else UNSAFE=$1; fi
  elif { [ -e "$o" ] || [ -L "$o" ]; } && _root_only "${o%/*}"; then
    AT=$o
  fi
  return 0
}
# $2 into the state file $1, whole: written and made 0644 through the one descriptor of the
# file mktemp made, then renamed into place. Where root alone can change the directory, the
# name mktemp gave stays its file until root renames it; WHY says why it was not written
# shellcheck disable=SC2317,SC2329,SC2034 # WHY is the step's
_put() {
  local d=${1%/*} tmp
  if _root_only_up "$d"; then mkdir -p -- "$d" 2>/dev/null || true; fi
  if ! _root_only "$d"; then
    WHY="${d#"$ROOT"} or a directory above it can be changed by another user than root; nothing is written there"
    return 1
  fi
  tmp=$(mktemp "$d/.${1##*/}.XXXXXX" 2>/dev/null) || { WHY="no temporary file in ${d#"$ROOT"}"; return 1; }
  if { printf '%s' "$2" >&3 && chmod 0644 /proc/self/fd/3; } 3> "$tmp"; then
    sync -- "$tmp" 2>/dev/null || true
    mv -f -T -- "$tmp" "$1" && return 0
  fi
  rm -f -- "$tmp"
  WHY="${1#"$ROOT"} could not be written"
  return 1
}
'''),
    ('mounted', r'''_mounted() {
  local t
  t=$(findmnt -rn -o FSTYPE --mountpoint "$1" 2>/dev/null) || return 1
  [ "$t" = ocfs2 ]
}
'''),
    ('dlmfs', r'''# MK Dec 2026 - the lock domain an OCFS2 tool keeps in dlmfs while it runs: /dlm/<UUID>, one
# file per lock (libo2dlm). A tool that does not end, such as a tunefs.ocfs2 killed during an
# online grow, leaves it behind, and the node stays in the DLM domain of the volume after its
# unmount. _dlmfs_left <UUID> says in DLMFS_LEFT what is left there, with the way out
DLMFS_LEFT=
# shellcheck disable=SC2317,SC2329 # a step that never refuses for it leaves it be
_dlmfs_left() {
  local d=$ROOT/dlm/$1 f n=0
  DLMFS_LEFT=
  [ -d "$d" ] || return 1
  for f in "$d"/* "$d"/.[!.]* "$d"/..?*; do
    [ -e "$f" ] && n=$((n + 1))
  done
  # shellcheck disable=SC2034 # read by the step that refuses with it
  DLMFS_LEFT=": dlmfs still holds its lock domain /dlm/$1 ($n lock file(s)), which a tunefs.ocfs2 or another OCFS2 tool left that did not end. With no OCFS2 tool running here, rm -r /dlm/$1 takes it away, as o2cb does when it goes offline; or reboot the node"
}
# whether an OCFS2 tool that takes cluster locks runs on this node
# shellcheck disable=SC2317,SC2329
_ocfs2_tool() { pgrep -x 'tunefs\.ocfs2|fsck\.ocfs2|mkfs\.ocfs2' >/dev/null 2>&1; }
# DLMFS_DID: none (nothing left), removed, or kept (a tool runs, or the kernel kept a lock a
# process holds; DLMFS_LEFT says what)
DLMFS_DID=
# shellcheck disable=SC2317,SC2329
_dlmfs_clear() {
  local d=$ROOT/dlm/$1
  DLMFS_DID=none
  [ -d "$d" ] || return 0
  if ! _ocfs2_tool; then rm -r -- "$d" 2>/dev/null || true; fi
  # shellcheck disable=SC2034 # read by the step that clears it
  if [ -d "$d" ]; then DLMFS_DID=kept; _dlmfs_left "$1" || true; else DLMFS_DID=removed; fi
}
'''),
    ('orphan', r'''# A file deleted while still open, which the orphan scan reads: kernels from 6.19 on refuse
# its link count of 0 until a kernel fix for orphaned inodes is in, and nothing on the
# filesystem is wrong (ocfs2_probe orphan_inode); a delete that reads such an inode meets the
# same refusal. _orphan "<line>" answers 0 for the line that names the inode, 2 for the -117
# status lines its task logs next (the reader's one, the three of a delete), 1 for others.
# Any other line of that task ends them, and so does an OCFS2 error that names no task
ORPHAN_RX='Invalid dinode #[0-9]{1,20}: Corrupt state \(nlink = 0 or mode = [1-9][0-9]{0,5}\)'
ORPHAN_NEXT_RX='\):ocfs2_[a-z0-9_]+:[0-9]+ ERROR: status = -117([^0-9]|$)'
KTASK_RX='\(([^,()]{1,64}),([0-9]{1,10}),[0-9]{1,6}\):'
# the tasks whose status lines of a refused orphan may come next, each as (comm,pid)
ORPHAN_TASKS=
_orphan() {
  local task=
  if [[ $1 =~ $KTASK_RX ]]; then task="(${BASH_REMATCH[1]},${BASH_REMATCH[2]})"; fi
  if [ -n "$task" ] && [[ $ORPHAN_TASKS == *"$task"* ]]; then
    if [[ $1 =~ $ORPHAN_NEXT_RX ]]; then return 2; fi
    ORPHAN_TASKS=${ORPHAN_TASKS//"$task"/}
  elif [ -z "$task" ] && [[ $1 == *'OCFS2: ERROR'* ]]; then
    ORPHAN_TASKS=
  fi
  if [[ $1 =~ $ORPHAN_RX ]]; then
    [ -z "$task" ] || ORPHAN_TASKS+=$task
    return 0
  fi
  return 1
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
# a heartbeat region of any cluster on the map or one of its paths, whatever its signature reads
for r in "$ROOT"/sys/kernel/config/cluster/*/heartbeat/*/dev; do
  [ -f "$r" ] || continue
  v=; IFS= read -r v 2>/dev/null < "$r" || true
  [ -n "$v" ] || continue
  for d in "$DM" "${slaves[@]}"; do
    if [ "$v" = "$d" ]; then
      c=${r%/heartbeat/*}
      _hit region "${c##*/}"
    fi
  done
done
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
    ACTION) echo '^(add|remove)$' ;;
    WWIDS) echo "list:1:8:$RX_WWID" ;;
    UUIDS) echo 'list:1:8:^[0-9A-F]{32}$' ;;
    ONLINE) echo '^[01]$' ;;
    MODE_GLOBAL) echo '^[01]$' ;;
    *) return 1 ;;
  esac
}
_doc
_need CLUSTER ACTION ONLINE
CLUSTER=${DOC[CLUSTER]}
ACTION=${DOC[ACTION]}
CONF=$ROOT/etc/ocfs2/cluster.conf
C=$ROOT/sys/kernel/config/cluster/$CLUSTER/heartbeat
D=$ROOT/sys/kernel/debug/o2hb
if [ "$ACTION" = add ]; then
  _need WWIDS
  [ -z "${DOC[UUIDS]+x}" ] || _refuse "UUIDS names regions to remove, not to add"
else
  _need UUIDS
  [ -z "${DOC[WWIDS]+x}${DOC[MODE_GLOBAL]+x}" ] || _refuse "a removal takes neither WWIDS nor MODE_GLOBAL"
fi
[[ -f $CONF && ! -L $CONF ]] || _refuse "there is no /etc/ocfs2/cluster.conf to change regions in"
grep -qxF "	name = $CLUSTER" "$CONF" || _refuse "/etc/ocfs2/cluster.conf does not describe $CLUSTER"
LIVE=0
if [ "${DOC[ONLINE]}" = 1 ] && [ -d "$ROOT/sys/kernel/config/cluster/$CLUSTER" ]; then LIVE=1; fi

_inconf() { grep -qxF "	region = $1" "$CONF"; }
_confregions() {
  local line
  while IFS= read -r line || [ -n "$line" ]; do
    if [[ $line =~ ^[[:space:]]*region[[:space:]]*=[[:space:]]*([0-9A-F]{32})[[:space:]]*$ ]]; then
      printf '%s\n' "${BASH_REMATCH[1]}"
    fi
  done < "$CONF"
}
# "uuid dev pid" of every region configfs has, '-' for what is not set yet
_cfg() {
  local r u d p v
  for r in "$C"/*/; do
    [ -d "$r" ] || continue
    u=${r%/}; u=${u##*/}
    [[ $u =~ ^[0-9A-F]{32}$ ]] || continue
    d=-; p=-
    v=; IFS= read -r v 2>/dev/null < "${r}dev" || true
    if [[ $v =~ ^[A-Za-z0-9._-]{1,32}$ ]]; then d=$v; fi
    v=; IFS= read -r v 2>/dev/null < "${r}pid" || true
    if [[ $v =~ ^[0-9]{1,10}$ ]]; then p=$v; fi
    printf '%s %s %s\n' "$u" "$d" "$p"
  done
}
# what o2cb runs: a region with its device and its writer
_running() {
  local u d p
  while read -r u d p; do
    if [ "$d" != - ] && [ "$p" != - ]; then printf '%s\n' "$u"; fi
  done < <(_cfg)
}
# the region UUIDs on a multipath map of this node, from one scan of every device
declare -A ONMAP=()
_scan() {
  local line t b u
  local -a f
  _bounded 60 mounted.ocfs2 -d
  if [ "$RC" != 0 ] || [ "$CUT" != 0 ]; then return 1; fi
  while IFS= read -r line; do
    read -r -a f <<< "$line"
    if [ "${#f[@]}" -lt 5 ] || [ "${f[1]}" != o2cb ] || [ "${f[2]}" != "$CLUSTER" ] || [ "${f[3]}" != G ]; then
      continue
    fi
    [[ ${f[4]} =~ ^[0-9A-F]{32}$ ]] || continue
    t=$(readlink -f -- "$ROOT${f[0]}" 2>/dev/null) || continue
    b=${t##*/}
    [[ $b =~ ^dm-[0-9]{1,6}$ ]] || continue
    u=; IFS= read -r u 2>/dev/null < "$ROOT/sys/block/$b/dm/uuid" || true
    [ "${u#mpath-}" != "$u" ] || continue
    ONMAP[${f[4]}]=$b
  done <<< "$OUT"
}
declare -A GOING=()
# o2cb.init online looks each region of cluster.conf up by its UUID, and one it does not find
# stops the heartbeat of the node while it still exits 0: before an online every region that
# stays has to be on a map here
_precheck() {
  local u lack=
  _scan || _refuse "mounted.ocfs2 did not scan the devices (exit $RC): whether every region has its device here cannot be told"
  while IFS= read -r u; do
    [ -z "${GOING[$u]+x}" ] || continue
    [ -n "${ONMAP[$u]+x}" ] || lack+=" $u"
  done < <(_confregions)
  [ -z "$lack" ] || _refuse "region(s)$lack of cluster.conf have no device on this node: an online would stop every heartbeat here"
}

mapfile -t BEFORE < <(_running)
declare -A SAID=()
want=()
if [ "$ACTION" = add ]; then
  IFS=, read -r -a items <<< "${DOC[WWIDS]}"
  declare -A uuid=()
  for w in "${items[@]}"; do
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
  [ "$LIVE" = 0 ] || _precheck
  for w in "${items[@]}"; do
    u=${uuid[$w]}
    want+=("$u")
    if _inconf "$u"; then
      printf 'region %s %s present\n' "$w" "$u"
      continue
    fi
    _bounded 60 o2cb add-heartbeat "$CLUSTER" "$BYID$w"
    [ "$RC" = 0 ] || _fail "o2cb add-heartbeat for $w ended with exit $RC"
    _inconf "$u" || _fail "o2cb add-heartbeat for $w left no region in cluster.conf"
    printf 'region %s %s added\n' "$w" "$u"
  done
  if [ "${DOC[MODE_GLOBAL]:-0}" = 1 ]; then
    _bounded 60 o2cb heartbeat-mode "$CLUSTER" global
    [ "$RC" = 0 ] || _fail "o2cb heartbeat-mode ended with exit $RC"
    grep -qxF '	heartbeat_mode = global' "$CONF" || _fail "cluster.conf is not in global heartbeat mode afterwards"
    printf 'mode global\n'
  fi
else
  IFS=, read -r -a items <<< "${DOC[UUIDS]}"
  for u in "${items[@]}"; do GOING[$u]=1; done
  if [ "$LIVE" = 1 ]; then
    for u in "${items[@]}"; do
      [ -d "$C/$u" ] || continue
      pin=; IFS= read -r pin 2>/dev/null < "$D/$u/pinned" || true
      if [ "$pin" = 1 ]; then
        printf 'pinned %s\n' "$u"
        _refuse "o2cb holds region $u: this node has a mount and 3 or fewer regions"
      fi
      [ "$pin" = 0 ] || _refuse "whether o2cb holds region $u cannot be read"
    done
    _precheck
  fi
  for u in "${items[@]}"; do
    if ! _inconf "$u"; then
      SAID[$u]=absent
      continue
    fi
    _bounded 60 o2cb remove-heartbeat "$CLUSTER" "$u"
    [ "$RC" = 0 ] || _fail "o2cb remove-heartbeat for $u ended with exit $RC"
    ! _inconf "$u" || _fail "o2cb remove-heartbeat left region $u in cluster.conf"
    SAID[$u]=removed
  done
fi

lost=; kept=; idle=; unconf=
if [ "${DOC[ONLINE]}" = 0 ]; then
  printf 'online skipped\n'
elif [ "$LIVE" = 0 ]; then
  printf 'online offline\n'
else
  _bounded $((60 + 20 * ${#items[@]})) o2cb.init online "$CLUSTER"
  printf '%s' "$OUT" | _log
  printf 'online done\n'
  # its exit code says nothing: what runs afterwards does
  tries=0
  while :; do
    NOW=" $(_running | tr '\n' ' ') "
    idle=
    for u in "${want[@]}"; do
      case $NOW in *" $u "*) ;; *) idle+=" $u" ;; esac
    done
    if [ -z "$idle" ] || [ "$tries" -ge 20 ]; then break; fi
    tries=$((tries + 1))
    sleep 1
  done
  for u in "${BEFORE[@]}"; do
    [ -z "${GOING[$u]+x}" ] || continue
    case $NOW in
      *" $u "*) ;;
      *) printf 'lost %s\n' "$u"; lost+=" $u" ;;
    esac
  done
  if [ "$ACTION" = remove ]; then
    for u in "${items[@]}"; do
      [ -d "$C/$u" ] || continue
      # remove-heartbeat dropped the stanza and the kernel kept the region: back by its UUID,
      # and only cluster.conf afterwards tells whether that worked
      _bounded 60 o2cb add-heartbeat "$CLUSTER" "$u"
      SAID[$u]=kept
      if _inconf "$u"; then kept+=" $u"; else unconf+=" $u"; fi
    done
  fi
fi
if [ "$ACTION" = remove ]; then
  for u in "${items[@]}"; do printf 'region %s %s\n' "$u" "${SAID[$u]}"; done
fi
while read -r u d p; do printf 'cfg %s %s %s\n' "$u" "$d" "$p"; done < <(_cfg)
while IFS= read -r u; do printf 'confregion %s\n' "$u"; done < <(_confregions)
sum=$(sha256sum < "$CONF")
printf 'conf %s\n' "${sum%% *}"
[ -z "$lost" ] || _fail "o2cb stopped region(s)$lost while it went online"
[ -z "$unconf" ] || _fail "the kernel kept region(s)$unconf and o2cb add-heartbeat did not put them back into cluster.conf"
[ -z "$kept" ] || _fail "the kernel kept region(s)$kept; they are back in cluster.conf"
[ -z "$idle" ] || _fail "region(s)$idle did not start"
_end ok 0
'''

_UNITS = r'''_key() {
  case $1 in
    ACTIONS) echo 'list:1:32:^(daemon-reload|sysctl|sysctl-restore|units-keep|units-restore|o2cb-stop|o2cb-start|o2cb-dropin-restore|o2cb-dropin-discard|leave-hold|leave-release|ha-maint-release|state-discard|san-start|(enable|enable-now|disable|start|stop|restart|mask|unmask|trigger):[A-Za-z0-9@._-]{1,100})$' ;;
    *) return 1 ;;
  esac
}
_unit() {
  local id
  case $1 in
    o2cb.service|ocfs2.service|pegaprox-ocfs2-san.service|pegaprox-ocfs2-gate.service|pegaprox-ocfs2-retry.timer|pegaprox-ocfs2-retry.service) return 0 ;;
    pegaprox-ocfs2-hbwatch.service|pegaprox-ocfs2-trim.timer|pegaprox-ocfs2-trim.service) return 0 ;;
    pegaprox-ocfs2-jfence.service|pegaprox-ocfs2-vmlock.timer|pegaprox-ocfs2-vmlock.service) return 0 ;;
    pegaprox-ocfs2@*.service)
      id=${1#pegaprox-ocfs2@}; id=${id%.service}
      [[ $id =~ $RX_STOREID ]] || return 1
      case $id in domain|bundle) return 1 ;; esac
      return 0 ;;
  esac
  return 1
}
DROPIN=$ROOT/etc/systemd/system/o2cb.service.d/50-pegaprox.conf
# where an older PegaProx moved the drop-in for a stop; restore still puts such a copy back
HELD=$ROOT/run/pegaprox-ocfs2/o2cb-50-pegaprox.conf
# the stop goes through a runtime drop-in that sorts after ours and lifts RefuseManualStop;
# the one in /etc never moves, so a reboot in between keeps the SAN order and the live check
STOPPABLE=$ROOT/run/systemd/system/o2cb.service.d/90-pegaprox-stop.conf
# what panic_on_oops and panic were before the first apply; on disk, so a teardown after a
# reboot still knows them
KEPT=$ROOT/var/lib/pegaprox-ocfs2/ocfs2-sysctl-before
# the same for o2cb.service's unit file state and whether ocfs2.service was masked
UNITS_KEPT=$ROOT/var/lib/pegaprox-ocfs2/ocfs2-units-before
# while it is there the node left its domain: retry, gate and the mount units hold back
MAINT=$ROOT/run/pegaprox/ocfs2-maint
# the gate notes here that it asked HA for maintenance of this node
HA_MARK=$ROOT/var/lib/pegaprox-ocfs2/ocfs2-ha-maint
# what the trim, fsck, watch, retry and apt runs keep; state-discard takes it along
TRIM_DIR=$ROOT/var/lib/pegaprox-ocfs2/ocfs2-trim
WATCH_DIR=$ROOT/run/pegaprox-ocfs2
APT_RC=$ROOT/run/pegaprox-ocfs2-apt.rc
APT_PID=$ROOT/run/pegaprox-ocfs2-apt.pid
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
    trigger) [ "$u" = pegaprox-ocfs2-retry.service ] || _refuse "$a: only the retry run is triggered" ;;
  esac
done
_state() { systemctl "$1" -- "$2" 2>/dev/null || true; }
_stopped() { [ "$1" = inactive ] || [ "$1" = failed ]; }
_ok() { printf 'done %s %s\n' "$A" "$(_safe "$*")"; }
# o2cb.service stopped through a runtime drop-in that lifts its RefuseManualStop for this stop
# only; SAID says how it went
SAID=
_o2cb_stop() {
  local s v
  while read -r _ t f _; do
    [ "$f" = ocfs2 ] && { WHY="an OCFS2 filesystem is mounted at $(_safe "$t")"; return 1; }
  done < "$ROOT/proc/self/mounts"
  if ! mkdir -p -- "${STOPPABLE%/*}" || ! printf '[Unit]\nRefuseManualStop=no\n' > "$STOPPABLE"; then
    rm -f -- "$STOPPABLE"
    WHY="${STOPPABLE#"$ROOT"} could not be written"
    return 1
  fi
  _bounded 60 _sc daemon-reload
  _bounded 300 _sc stop -- o2cb.service
  s=$(_state is-active o2cb.service)
  # the refusal is back either way, before anything is said
  rm -f -- "$STOPPABLE"
  _bounded 60 _sc daemon-reload
  v=$RC
  # stopped only where systemd says so; no answer is no stop
  if ! _stopped "$s"; then
    WHY="o2cb did not stop (it is $(_safe "${s:-unknown}")); its stop is refused again"
    return 1
  fi
  if [ "$v" = 0 ]; then SAID=stopped; else SAID="stopped; the reload after it ended with exit $v"; fi
}
# whether any o2cb cluster is online in configfs: o2cb.init offline takes it away and leaves
# o2cb.service active
_o2cb_online() {
  local c
  for c in "$ROOT"/sys/kernel/config/cluster/*/; do
    [ -d "$c" ] && return 0
  done
  return 1
}
# a stop or disable that failed because systemd has no file for the unit: nothing runs
# from it and nothing enables it, as on a node a teardown cleaned before
_no_file() {
  case $1 in stop|disable) ;; *) return 1 ;; esac
  [ "$(systemctl show -p LoadState --value -- "$2" 2>/dev/null || true)" = not-found ] || return 1
  [ "$1" = disable ] || [ "$(_state is-active "$2")" = inactive ]
}
WHY=
_kernel() { local v=; IFS= read -r v 2>/dev/null < "$ROOT/proc/sys/kernel/$1" || true; printf '%s' "$v"; }
# a note in a directory another user can change is none, and says so
_unsafe() { WHY="${UNSAFE#"$ROOT"} is in a directory another user than root can change; it is not read"; }
_keep_sysctl() {
  local a b
  # a later apply finds the first one's values in place: those are the node's own
  _at "$KEPT"
  [ -z "$UNSAFE" ] || { _unsafe; return 1; }
  if [ -n "$AT" ]; then
    [ ! -L "$AT" ] || { WHY="${AT#"$ROOT"} is a symbolic link"; return 1; }
    return 0
  fi
  a=$(_kernel panic_on_oops); b=$(_kernel panic)
  { [[ $a =~ ^-?[0-9]{1,10}$ ]] && [[ $b =~ ^-?[0-9]{1,10}$ ]]; } || { WHY="panic_on_oops and panic could not be read"; return 1; }
  # errexit does not hold inside _act: a short write would become the baseline for good
  _put "$KEPT" "panic_on_oops=$a"$'\n'"panic=$b"$'\n'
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
# the note of the units ($1, where _at found it) read strictly into K_O2CB and K_OCFS2: its
# two lines in their order, nothing more
K_O2CB=
K_OCFS2=
_units_kept() {
  local f=$1 line k v n=0
  K_O2CB=; K_OCFS2=
  [[ -f $f && ! -L $f ]] || { WHY="${f#"$ROOT"} is not a plain file"; return 1; }
  while IFS= read -r line; do
    n=$((n + 1))
    k=${line%%=*}; v=${line#*=}
    case $n:$k in
      1:o2cb.service) [[ $v =~ ^[a-z][a-z-]{0,30}$ ]] && K_O2CB=$v ;;
      2:ocfs2.service) [[ $v =~ ^(masked|unmasked)$ ]] && K_OCFS2=$v ;;
      *) false ;;
    esac || { WHY="${f#"$ROOT"} is not as this step writes it"; return 1; }
  done < "$f"
  [[ -n $K_O2CB && -n $K_OCFS2 ]] || { WHY="${f#"$ROOT"} is not as this step writes it"; return 1; }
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
      _at "$KEPT"
      [ -z "$UNSAFE" ] || { _unsafe; return 1; }
      if [ -z "$AT" ]; then _ok "nothing kept"; return 0; fi
      [[ -f $AT && ! -L $AT ]] || { WHY="${AT#"$ROOT"} is not a plain file"; return 1; }
      local k line n=0 oops='' pan=''
      while IFS= read -r line; do
        n=$((n + 1))
        k=${line%%=*}; v=${line#*=}
        { [ "$n" -le 2 ] && [[ $v =~ ^-?[0-9]{1,10}$ ]]; } || { WHY="${AT#"$ROOT"} is not as this step writes it"; return 1; }
        case $k in
          panic_on_oops) [ -z "$oops" ] && oops=$v ;;
          panic) [ -z "$pan" ] && pan=$v ;;
          *) false ;;
        esac || { WHY="${AT#"$ROOT"} is not as this step writes it"; return 1; }
      done < "$AT"
      [[ -n $oops && -n $pan ]] || { WHY="${AT#"$ROOT"} is not as this step writes it"; return 1; }
      if ! { printf '%s\n' "$oops" > "$ROOT/proc/sys/kernel/panic_on_oops" && printf '%s\n' "$pan" > "$ROOT/proc/sys/kernel/panic"; }; then
        WHY="panic_on_oops and panic could not be set back"
        return 1
      fi
      rm -f -- "$AT"
      _ok "panic_on_oops $oops, panic $pan" ;;
    units-keep)
      # the first record stays: a later one would only see what PegaProx set up itself
      _at "$UNITS_KEPT"
      [ -z "$UNSAFE" ] || { _unsafe; return 1; }
      if [ -n "$AT" ]; then
        [ ! -L "$AT" ] || { WHY="${AT#"$ROOT"} is a symbolic link"; return 1; }
        _units_kept "$AT" || return 1
        _ok "kept before: o2cb.service $K_O2CB, ocfs2.service $K_OCFS2"
        return 0
      fi
      local o m
      o=$(_file_state o2cb.service) || { WHY="the unit file state of o2cb.service could not be read"; return 1; }
      m=$(_file_state ocfs2.service) || { WHY="whether ocfs2.service is masked could not be read"; return 1; }
      if [ "$m" = masked ]; then m=masked; else m=unmasked; fi
      _put "$UNITS_KEPT" "o2cb.service=$o"$'\n'"ocfs2.service=$m"$'\n' || return 1
      _ok "o2cb.service $o, ocfs2.service $m" ;;
    units-restore)
      # never a start or a stop: o2cb is enabled where it was enabled and disabled where it
      # was not (the package's postinst may have enabled it since), ocfs2.service masked
      # again only where it was masked. With nothing kept (a domain from before the record,
      # a node cleaned already) ocfs2.service ends unmasked and o2cb stays as it is
      local was=kept
      _at "$UNITS_KEPT"
      [ -z "$UNSAFE" ] || { _unsafe; return 1; }
      if [ -n "$AT" ]; then
        _units_kept "$AT" || return 1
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
      if [ -n "$AT" ]; then rm -f -- "$AT" || { WHY="${AT#"$ROOT"} could not be removed"; return 1; }; fi
      if [ "$was" = kept ]; then _ok "o2cb.service $K_O2CB, ocfs2.service $K_OCFS2"; else _ok "nothing kept"; fi ;;
    o2cb-stop)
      _o2cb_stop || return 1
      _ok "$SAID" ;;
    o2cb-start)
      # a start does nothing for a unit systemd holds active, and o2cb taken offline by hand
      # stays active: that one is stopped first, then started as any other
      local how=started
      if [ "$(_state is-active o2cb.service)" = active ] && ! _o2cb_online; then
        _o2cb_stop || return 1
        how="stopped (active with no cluster online), then started"
      fi
      _bounded 300 _sc start -- o2cb.service
      if [ "$RC" != 0 ]; then
        printf '%s' "$OUT" | _log
        WHY="systemctl start o2cb.service ended with exit $RC"
        return 1
      fi
      s=$(_state is-active o2cb.service)
      [ "$s" = active ] || { WHY="o2cb.service is $(_safe "${s:-unknown}") after systemctl start"; return 1; }
      _o2cb_online || { WHY="o2cb.service is active, but no cluster is online"; return 1; }
      _ok "$how" ;;
    san-start)
      # MK Dec 2026 - the SAN unit runs the domain.conf and the scripts there are now. It is a
      # oneshot that stays active after its run, also through a teardown that took its file
      # away, until the node reboots, and a start runs nothing for a unit systemd holds active:
      # while o2cb is stopped it is restarted, as the retry timer does. o2cb requires it, so
      # where o2cb runs the run it came up with stays; o2cb active with no cluster online is
      # stopped first, as o2cb-start would stop it before its start
      local how=started pre=
      s=$(_state is-active o2cb.service)
      if [ "$s" = active ] && ! _o2cb_online; then
        _o2cb_stop || return 1
        s=$(_state is-active o2cb.service)
        pre="o2cb stopped first (active with no cluster online), "
      fi
      v=start
      if [ "$(_state is-active pegaprox-ocfs2-san.service)" = active ]; then
        if _stopped "$s"; then
          v=restart; how="run again (active from an earlier run)"
        else
          how="active, o2cb runs on that run"
        fi
      fi
      _bounded 300 _sc "$v" -- pegaprox-ocfs2-san.service
      if [ "$RC" != 0 ]; then
        printf '%s' "$OUT" | _log
        WHY="systemctl $v pegaprox-ocfs2-san.service ended with exit $RC"
        return 1
      fi
      s=$(_state is-active pegaprox-ocfs2-san.service)
      [ "$s" = active ] || { WHY="pegaprox-ocfs2-san.service is $(_safe "${s:-unknown}") after systemctl $v"; return 1; }
      _ok "$pre$how" ;;
    o2cb-dropin-restore)
      # what a stop that broke off left in /run goes first
      rm -f -- "$STOPPABLE"
      if [ -f "$HELD" ]; then
        [ ! -e "$DROPIN" ] || { WHY="a drop-in of o2cb is in place already and one is held aside"; return 1; }
        mkdir -p -- "${DROPIN%/*}"
        mv -f -- "$HELD" "$DROPIN" || { WHY="the drop-in of o2cb could not be put back"; return 1; }
        _bounded 60 _sc daemon-reload
        [ "$RC" = 0 ] || { WHY="systemctl daemon-reload ended with exit $RC"; return 1; }
        _ok restored
      elif [ -f "$DROPIN" ]; then
        # the usual case: the drop-in never left; the reload drops what a stop allowed
        _bounded 60 _sc daemon-reload
        [ "$RC" = 0 ] || { WHY="systemctl daemon-reload ended with exit $RC"; return 1; }
        _ok "in place"
      else
        WHY="the drop-in of o2cb is neither in place nor held aside"
        return 1
      fi ;;
    o2cb-dropin-discard)
      # the domain leaves this node for good: no copy of the drop-in is put back later
      rm -f -- "$HELD" "$STOPPABLE"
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
      _at "$HA_MARK"
      [ -z "$UNSAFE" ] || { _unsafe; WHY="$WHY; the HA maintenance stays"; return 1; }
      if [ -z "$AT" ]; then _ok "no marker"; return 0; fi
      node=$(hostname -s 2>/dev/null || true)
      [[ $node =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$ ]] || { WHY="the short host name of this node is not one Proxmox VE takes"; return 1; }
      _bounded 30 ha-manager crm-command node-maintenance disable "$node"
      if [ "$RC" != 0 ]; then
        printf '%s' "$OUT" | _log
        WHY="ha-manager node-maintenance disable ended with exit $RC; the marker stays"
        return 1
      fi
      rm -f -- "$AT" || { WHY="HA maintenance is lifted, but ${AT#"$ROOT"} could not be removed"; return 1; }
      _ok lifted ;;
    state-discard)
      # the domain leaves this node for good: what the runs kept for the status goes with it,
      # or a later domain here reads an old trim, fsck or watch as its own. Also what an older
      # node bundle left in /var/lib/pegaprox
      local f n=0 left=0
      local -a gone=("$TRIM_DIR"/*.state "$OLD_STATE"/ocfs2-trim/*.state "$STATE"/ocfs2-fsck-*.result
                     "$OLD_STATE"/ocfs2-fsck-*.result "$WATCH_DIR/hbwatch" "$ROOT/run/pegaprox-ocfs2-retry.stamp" "$MAINT"
                     "$STATE"/ocfs2-jfence.marker)
      # an install that still runs keeps its two: the next one waits for it by them
      [ ! -s "$APT_RC" ] || gone+=("$APT_RC" "$APT_PID")
      for f in "${gone[@]}"; do
        [ -e "$f" ] || [ -L "$f" ] || continue
        [ ! -L "${f%/*}" ] || { WHY="${f%/*}"; WHY="${WHY#"$ROOT"} is a symbolic link"; return 1; }
        # a file goes only where nobody but root can swap its directory for a link to another
        # one: the old trim states stay where another user can change /var/lib/pegaprox
        if ! _root_only "${f%/*/*}"; then left=$((left + 1)); continue; fi
        rm -f -- "$f" || { WHY="${f#"$ROOT"} could not be removed"; return 1; }
        n=$((n + 1))
      done
      rmdir -- "$TRIM_DIR" 2>/dev/null || true
      rmdir -- "$OLD_STATE/ocfs2-trim" 2>/dev/null || true
      rmdir -- "$WATCH_DIR" 2>/dev/null || true
      if [ "$left" = 0 ]; then
        _ok "$n removed"
      else
        _ok "$n removed, $left left below a directory another user than root can change"
      fi ;;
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
        # queued as its timer queues it; the run itself is not waited for
        trigger) _bounded 60 _sc start --no-block -- "$u" ;;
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
        trigger) s=queued ;;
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
    ACTION) echo '^(mount|unmount|users|barrier)$' ;;
    STOREID) echo "$RX_STOREID" ;;
    BARRIER) echo '^[01]$' ;;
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
if [ "${DOC[ACTION]}" = users ]; then
  # read only: who holds the mount, for a reboot that would unmount it under them
  if ! _mounted "$MP"; then
    printf 'unmounted %s already\n' "$ID"
    _end ok 0
  fi
  _only_ours
  rc=0
  _users || rc=$?
  [ "$rc" != 2 ] || _fail "whether processes use $MP cannot be told (fuser exit $RC)"
  if [ "$rc" = 1 ]; then printf 'inuse %s\n' "$ID"; else printf 'idle %s\n' "$ID"; fi
  _end ok 0
fi
# MK Dec 2026 - BAR: 1 when the mount at $MP runs with write barriers (OCFS2 shows barrier=1 only
# when set), RO: 1 when it is read-only
BAR=
RO=
_mount_opts() {
  local o
  o=$(findmnt -rn -o OPTIONS --mountpoint "$MP" 2>/dev/null) || return 1
  [ -n "$o" ] || return 1
  BAR=0; RO=0
  case ",$o," in *,barrier=1,*) BAR=1 ;; esac
  case ",$o," in *,ro,*) RO=1 ;; esac
}
# a remount holds this lock while it runs, mount itself included: one that outlives the step
# that started it still holds it, and no second remount of $ID starts here meanwhile
LOCK=$ROOT/run/pegaprox-ocfs2/remount-$ID.lock
REMOUNT_WAIT=60
REMOUNT_LATE=30
# shellcheck disable=SC2317,SC2329 # through _bounded
_remount() { flock -n 9 || return 75; mount -o "remount,barrier=$1" "$MP" 2>&1; } 9>>"$LOCK"
# 0 while a remount of $ID holds the lock
_remounting() {
  local fd
  exec {fd}>>"$LOCK" || _fail "the remount lock ${LOCK#"$ROOT"} cannot be opened"
  if flock -n "$fd"; then exec {fd}>&-; return 1; fi
  exec {fd}>&-
}
# whether this node's mount table can be read at all; reading it touches no filesystem
_table() { IFS= read -r _ 2>/dev/null < /proc/self/mountinfo; }
if [ "${DOC[ACTION]}" = barrier ]; then
  # the fstab line has the option already: a remount reads it again, and this one says it
  _need BARRIER
  want=${DOC[BARRIER]}
  if ! _mounted "$MP"; then
    # MK Dec 2026 - "not mounted" only from a mount table that was read and has nothing else at
    # $MP either: another filesystem there keeps $ID from its next mount
    _table || _fail "the mounts of this node cannot be read"
    if t=$(findmnt -rn -o FSTYPE --mountpoint "$MP" 2>/dev/null); then
      _fail "$MP holds another filesystem ($(_safe "${t:-?}")), not $ID; it stays mounted"
    fi
    printf 'unmounted %s already\n' "$ID"
    _end ok 0
  fi
  _only_ours
  _mount_opts || _fail "the mount options of $MP cannot be read"
  [ "$RO" = 0 ] || _fail "$MP is mounted read-only, as OCFS2 does after an error; its barriers stay as they are"
  # MK Dec 2026 - a remount of an earlier step that still runs may change the options yet: what
  # they say now is no answer until it has ended, "already" included
  mkdir -p -- "${LOCK%/*}" 2>/dev/null || true
  if _remounting; then
    printf 'remounting %s\n' "$ID"
    _fail "a remount of $MP that an earlier step started still runs; none starts here until it has ended"
  fi
  if [ "$BAR" = "$want" ]; then
    printf 'barrier %s %s already\n' "$ID" "$want"
    _end ok 0
  fi
  _bounded "$REMOUNT_WAIT" _remount "$want"
  printf '%s' "$OUT" | _log
  if [ "$RC" = 124 ]; then
    # MK Dec 2026 - a remount writes out what the node holds first, which a slow array draws
    # out. It is never killed: the step waits a little longer, and one that still runs is told
    # apart, so the job starts no remount on another node while it may
    stop=$((SECONDS + REMOUNT_LATE))
    while [ "$SECONDS" -lt "$stop" ] && _remounting; do sleep 1; done
    if _remounting; then
      printf 'remounting %s\n' "$ID"
      _fail "mount -o remount,barrier=$want of $MP still runs after $((REMOUNT_WAIT + REMOUNT_LATE)) s; it is left to finish"
    fi
  fi
  _mount_opts || _fail "the mount options of $MP cannot be read after the remount (exit $RC)"
  [ "$BAR" = "$want" ] || _fail "$MP runs with barrier=$BAR after mount -o remount,barrier=$want (exit $RC)"
  printf 'barrier %s %s\n' "$ID" "$want"
  _end ok 0
fi
if [ "${DOC[ACTION]}" = mount ]; then
  if _mounted "$MP"; then
    _only_ours
    # and how it runs, for an import that takes the barriers over from the mounts
    _mount_opts && printf 'barrier %s %s already\n' "$ID" "$BAR"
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

# --- the node set of a running member, and the looks a node change takes -----------------

# register-cluster (or a whole o2cb.init online) on a member whose cluster.conf the installer
# has just rewritten with another node set. Judged by configfs, never by the exit: o2cb says
# 0 where the kernel kept the old set. Nothing here stops a region, unmounts or touches a unit
_MEMBER = r'''_key() {
  case $1 in
    CLUSTER) echo "$RX_CLUSTER" ;;
    MODE) echo '^(register|online)$' ;;
    CONF_SHA256|O2CB_SHA256|BEFORE_SHA256|AFTER_SHA256) echo '^[0-9a-f]{64}$' ;;
    THRESHOLD) echo '^[0-9]{1,2}$' ;;
    REGIONS) echo 'list:1:32:^[0-9A-Za-z][0-9A-Za-z._:-]{1,127}@[0-9A-F]{32}$' ;;
    NODES) echo 'list:1:255:^[0-9]{1,3}:[A-Za-z0-9-]{1,63}:[0-9]{1,3}(\.[0-9]{1,3}){3}$' ;;
    GONE) echo '^[0-9]{1,3}$' ;;
    *) return 1 ;;
  esac
}
_doc
_need CLUSTER MODE CONF_SHA256 O2CB_SHA256 BEFORE_SHA256 AFTER_SHA256 THRESHOLD REGIONS NODES
CLUSTER=${DOC[CLUSTER]}
MODE=${DOC[MODE]}
CONF=$ROOT/etc/ocfs2/cluster.conf
O2CB=$ROOT/etc/default/o2cb
C=$ROOT/sys/kernel/config/cluster/$CLUSTER
D=$ROOT/sys/kernel/debug/o2hb
NC=$ROOT/sys/kernel/debug/o2net/connected_nodes
R=
_read1() {
  R=
  IFS= read -r R 2>/dev/null < "$1" || [ -n "$R" ] || return 1
  R=${R//[![:graph:]]/?}
}
_sum() { local s; s=$(sha256sum < "$1") || return 1; printf '%s' "${s%% *}"; }
# the canonical text of the verify step, so both hash configfs alike
_cfs_text() {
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
CFS=
_cfs() { local s; s=$(_cfs_text "$CLUSTER" | sha256sum) || return 1; CFS=${s%% *}; }
_running() {
  local r
  for r in "$C"/heartbeat/*/; do
    [ -d "$r" ] || continue
    r=${r%/}; r=${r##*/}
    if [[ $r =~ ^[0-9A-F]{32}$ ]]; then printf '%s\n' "$r"; fi
  done
  return 0
}
_count() {
  local v
  local -a vals
  if [ ! -r "$1" ]; then printf -- '-'; return 0; fi
  v=$(head -c 4096 "$1" | tr -s '\n\t ' '   ')
  read -r -a vals <<< "$v"
  printf '%s' "${#vals[@]}"
}
# whether the node number $2 is in the number list of the file $1
_has() {
  local v
  v=$(head -c 4096 "$1" 2>/dev/null | tr -s '\n\t ' '   ') || return 1
  [[ " $v " == *" $2 "* ]]
}
# shellcheck disable=SC2317,SC2329 # through _bounded
_o2() { o2cb "$@" 2>&1; }
# shellcheck disable=SC2317,SC2329
_o2init() { o2cb.init "$@" 2>&1; }
_post() {
  local -a now
  _cfs || _fail "the configuration of $CLUSTER in configfs cannot be read afterwards"
  printf 'configfs %s\n' "$CFS"
  mapfile -t now < <(_running)
  printf 'post regions %s quorum %s\n' "${#now[@]}" "$(_count "$D/quorum_regions")"
}
[[ -f $CONF && ! -L $CONF ]] || _refuse "/etc/ocfs2/cluster.conf is not a plain file"
[ "$(_sum "$CONF")" = "${DOC[CONF_SHA256]}" ] || _refuse "/etc/ocfs2/cluster.conf is not the one PegaProx wrote for this change"
[[ -f $O2CB && ! -L $O2CB ]] || _refuse "/etc/default/o2cb is not a plain file"
[ "$(_sum "$O2CB")" = "${DOC[O2CB_SHA256]}" ] || _refuse "/etc/default/o2cb is not the one of the domain"
[ -d "$C" ] || _refuse "o2cb does not run $CLUSTER on this node"
if ! _read1 "$C/heartbeat/mode" || [ "$R" != global ]; then _refuse "the heartbeat of $CLUSTER is not in global mode"; fi
if ! _read1 "$C/heartbeat/dead_threshold" || [ "$R" != "${DOC[THRESHOLD]}" ]; then
  _refuse "the heartbeat of $CLUSTER runs with another threshold than the domain"
fi
_cfs || _fail "the configuration of $CLUSTER in configfs cannot be read"
if [ "$CFS" = "${DOC[AFTER_SHA256]}" ]; then
  printf 'state after\n'
  _post
  _end ok 0
fi
[ "$CFS" = "${DOC[BEFORE_SHA256]}" ] || _refuse "configfs runs neither the old nor the new node set of $CLUSTER"
me=$(hostname -s 2>/dev/null || true)
found=
IFS=, read -r -a nodes <<< "${DOC[NODES]}"
for e in "${nodes[@]}"; do
  n=${e#*:}; n=${n%%:*}
  if [ "$n" = "$me" ]; then found=1; fi
done
# register drops every node cluster.conf no longer names, and the kernel pins the one it runs on
[ -n "$found" ] || _refuse "this node ($(_safe "$me")) is not in the node set it is to run"
IFS=, read -r -a regions <<< "${DOC[REGIONS]}"
for e in "${regions[@]}"; do
  w=${e%@*}; u=${e#*@}
  _dm_of "$w" || _refuse "region LUN $w has no multipath map on this node"
  [ "$(_bytes_of "$DM")" -gt 0 ] || _refuse "the map of $w has no size on this node"
  rc=0
  _sb "$BYID$w" || rc=$?
  [ "$rc" = 0 ] || _refuse "what $w carries cannot be read"
  read -r st cl fl su _ <<< "$SB"
  if [ "$st" != o2cb ] || [ "$cl" != "$CLUSTER" ] || [ "$fl" != G ] || [ "$su" != "$u" ]; then
    _refuse "$w does not carry region $u of $CLUSTER"
  fi
  [ -d "$C/heartbeat/$u" ] || _refuse "region $u does not run on this node"
  printf 'region %s %s running\n' "$u" "$DM"
done
if [ -n "${DOC[GONE]+x}" ]; then
  g=${DOC[GONE]}
  if _has "$D/livenodes" "$g"; then _refuse "node $g still heartbeats here"; fi
  for r in "$D"/*/; do
    [ -d "$r" ] || continue
    if _has "${r}livenodes" "$g"; then _refuse "node $g still heartbeats on a region here"; fi
  done
  if [ -r "$NC" ] && _has "$NC" "$g"; then _refuse "o2net is still connected to node $g"; fi
  printf 'gone %s absent\n' "$g"
fi
mapfile -t pre < <(_running)
printf 'pre regions %s quorum %s\n' "${#pre[@]}" "$(_count "$D/quorum_regions")"
if [ "$MODE" = online ]; then
  _bounded 120 _o2init online "$CLUSTER"
else
  _bounded 120 _o2 register-cluster "$CLUSTER"
fi
printf 'apply rc %s\n' "$RC"
printf '%s' "$OUT" | _log
_post
lost=0
for u in "${pre[@]}"; do
  if [ ! -d "$C/heartbeat/$u" ]; then
    printf 'lost %s\n' "$u"
    lost=1
  fi
done
[ "$lost" = 0 ] || _fail "a heartbeat region stopped on this node during the change"
[ "$CFS" = "${DOC[AFTER_SHA256]}" ] || _fail "configfs does not run the new node set after o2cb $MODE (exit $RC)"
_end ok 0
'''

# Whether one o2cb number is alive anywhere this member can see it: in the heartbeat of the
# node and of each region, in o2net, and with DISK=1 in its slot on the region LUNs. Reads only
_SLOTWATCH = r'''_key() {
  case $1 in
    CLUSTER) echo "$RX_CLUSTER" ;;
    NUMBER) echo '^([0-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-4])$' ;;
    SAMPLES) echo '^[2-5]$' ;;
    EVERY) echo '^([2-9]|10)$' ;;
    DISK) echo '^[01]$' ;;
    REGIONS) echo 'list:1:32:^[0-9A-Za-z][0-9A-Za-z._:-]{1,127}@[0-9A-F]{32}$' ;;
    *) return 1 ;;
  esac
}
_doc
_need CLUSTER NUMBER SAMPLES EVERY DISK
N=${DOC[NUMBER]}
D=$ROOT/sys/kernel/debug/o2hb
NC=$ROOT/sys/kernel/debug/o2net/connected_nodes
regions=()
if [ "${DOC[DISK]}" = 1 ]; then
  _need REGIONS
  IFS=, read -r -a regions <<< "${DOC[REGIONS]}"
fi
_has() {
  local v
  v=$(head -c 4096 "$1" 2>/dev/null | tr -s '\n\t ' '   ') || return 1
  [[ " $v " == *" $N "* ]]
}
for ((i = 1; i <= DOC[SAMPLES]; i++)); do
  [ "$i" -eq 1 ] || sleep "${DOC[EVERY]}"
  if [ -r "$D/livenodes" ]; then
    live=0; where=
    if _has "$D/livenodes"; then live=1; fi
    for r in "$D"/*/; do
      [ -d "$r" ] || continue
      u=${r%/}; u=${u##*/}
      [[ $u =~ ^[0-9A-F]{32}$ ]] || continue
      if _has "${r}livenodes"; then live=1; where="$where${where:+ }$u"; fi
    done
    printf 'live %s %s %s\n' "$i" "$live" "${where:--}"
  else
    printf 'live %s unknown -\n' "$i"
  fi
  if [ ! -r "$NC" ]; then
    printf 'net %s unknown\n' "$i"
  elif _has "$NC"; then
    printf 'net %s 1\n' "$i"
  else
    printf 'net %s 0\n' "$i"
  fi
  for e in "${regions[@]}"; do
    w=${e%@*}; u=${e#*@}
    if ! _dm_of "$w"; then printf 'slot %s %s unread\n' "$i" "$u"; continue; fi
    bs=; IFS= read -r bs 2>/dev/null < "$ROOT/sys/block/$DM/queue/logical_block_size" || true
    # debugfs.ocfs2 reads 512-byte heartbeat blocks only
    if [ "$bs" != 512 ]; then printf 'slot %s %s unsupported\n' "$i" "$u"; continue; fi
    _bounded 10 debugfs.ocfs2 -R hb "$BYID$w"
    if [ "$RC" != 0 ] || [ "$CUT" = 1 ]; then
      printf 'log %s\n' "$(_safe "debugfs.ocfs2 on $w: exit $RC")"
      printf 'slot %s %s unread\n' "$i" "$u"
      continue
    fi
    sq=; gen=; bad=
    while read -r a b c d _; do
      [ "$a" = "$N:" ] || continue
      if [[ $b =~ ^[0-9]{1,3}$ && $c =~ ^[0-9a-fA-F]{1,16}$ && $d =~ ^[0-9a-fA-F]{1,16}$ ]]; then
        sq=$c; gen=$d
      else
        bad=1
      fi
    done <<< "$OUT"
    if [ -n "$bad" ]; then
      printf 'slot %s %s unread\n' "$i" "$u"
    elif [ -n "$sq" ]; then
      printf 'slot %s %s %s %s\n' "$i" "$u" "$sq" "$gen"
    else
      printf 'slot %s %s empty\n' "$i" "$u"
    fi
  done
done
_end ok 0
'''

# iSCSI and multipath on a node that joins a domain, within narrow lines: node records of the
# domain's targets on the default interface only (never a discovery, never an interface
# record), multipath -a for the domain's WWIDs, an FC rescan. CHAP secrets are never read
# or copied and multipath.conf is never written. read tells what is there and changes nothing
_SAN_SETUP = r'''_key() {
  case $1 in
    ACTION) echo '^(read|apply)$' ;;
    TARGETS) echo 'list:0:16:^(iqn\.[0-9]{4}-[0-9]{2}\.[A-Za-z0-9.-]+(:[A-Za-z0-9.:_-]{1,200})?|eui\.[0-9A-Fa-f]{16}|naa\.[0-9A-Fa-f]{16,32})@([0-9]{1,3}(\.[0-9]{1,3}){3}|\[[0-9A-Fa-f:]{2,39}\]):[0-9]{1,5}$' ;;
    RT) echo 'list:0:16:^[^#,]{1,300}#[0-9]{1,3}$' ;;
    WWIDS) echo "list:1:128:$RX_WWID" ;;
    PATHS) echo 'list:1:128:^[0-9A-Za-z][0-9A-Za-z._:-]{1,127}#[1-8]$' ;;
    PVE_MP|FC) echo '^[01]$' ;;
    *) return 1 ;;
  esac
}
_doc
_need ACTION WWIDS PATHS PVE_MP FC
targets=(); rts=()
declare -A RTO_OF=() WANT=()
if [ -n "${DOC[TARGETS]+x}" ]; then IFS=, read -r -a targets <<< "${DOC[TARGETS]}"; fi
if [ -n "${DOC[RT]+x}" ]; then IFS=, read -r -a rts <<< "${DOC[RT]}"; fi
IFS=, read -r -a wwids <<< "${DOC[WWIDS]}"
IFS=, read -r -a ps <<< "${DOC[PATHS]}"
for e in "${rts[@]}"; do RTO_OF[${e%#*}]=${e##*#}; done
for e in "${ps[@]}"; do WANT[${e%#*}]=${e##*#}; done
for w in "${wwids[@]}"; do [ -n "${WANT[$w]+x}" ] || _refuse "PATHS names no path count for $w"; done
R=
_read1() {
  R=
  IFS= read -r R 2>/dev/null < "$1" || [ -n "$R" ] || return 1
  R=${R//[![:graph:]]/?}
}
SESS=
SESS_OK=0
_sessions() {
  SESS=; SESS_OK=0
  _bounded 15 iscsiadm -m session
  # 21: no session at all
  if [ "$RC" = 0 ] || [ "$RC" = 21 ]; then SESS_OK=1; fi
  if [ "$RC" = 0 ]; then SESS=$OUT; fi
  return 0
}
_sessions_of() {
  local line n=0
  local -a cols
  if [ "$SESS_OK" != 1 ]; then printf -- '-'; return 0; fi
  while IFS= read -r line; do
    read -r -a cols <<< "$line"
    [ "${#cols[@]}" -ge 4 ] || continue
    if [ "${cols[3]}" = "$1" ] && [ "${cols[2]%,*}" = "$2" ]; then n=$((n + 1)); fi
  done <<< "$SESS"
  printf '%s' "$n"
}
# three keys of the default interface's record and nothing else: the CHAP user and secret
# stay where they are
REC=; AUTH=; START=; RTO=
_record() {
  local k eq v
  REC=absent; AUTH=unknown; START=-; RTO=-
  _bounded 15 iscsiadm -m node -T "$1" -p "$2" -I default -o show
  if [ "$RC" != 0 ]; then return 0; fi
  REC=present
  while read -r k eq v; do
    [ "$eq" = = ] || continue
    case $k in
      node.session.auth.authmethod)
        case $v in None|none) AUTH=none ;; CHAP|chap) AUTH=chap ;; *) AUTH=unknown ;; esac ;;
      node.startup)
        if [[ $v =~ ^[a-z]{1,16}$ ]]; then START=$v; fi ;;
      node.session.timeo.replacement_timeout)
        if [[ $v =~ ^[0-9]{1,6}$ ]]; then RTO=$v; fi ;;
    esac
  done <<< "$OUT"
  return 0
}
WW=$ROOT/etc/multipath/wwids
_listed() { [[ -f $WW && ! -L $WW ]] && grep -qxF "/$1/" "$WW"; }
ACT=0; TOT=0
_paths() {
  local sl st
  ACT=0; TOT=0
  _dm_of "$1" || return 1
  for sl in "$ROOT/sys/block/$DM/slaves"/*; do
    [ -e "$sl" ] || continue
    TOT=$((TOT + 1))
    st=; IFS= read -r st 2>/dev/null < "$ROOT/sys/block/${sl##*/}/device/state" || true
    if [ "$st" = running ]; then ACT=$((ACT + 1)); fi
  done
  return 0
}
_map() {
  if _paths "$1"; then
    printf 'map %s %s %s %s %s\n' "$1" "$DM" "$ACT" "$TOT" "$(_bytes_of "$DM")"
  else
    printf 'map %s - 0 0 0\n' "$1"
  fi
}
_fc_hosts() {
  local h n
  for h in "$ROOT"/sys/class/fc_host/host*/; do
    [ -d "$h" ] || continue
    n=${h%/}; n=${n##*/}
    if [[ $n =~ ^host[0-9]{1,5}$ ]]; then printf '%s\n' "$n"; fi
  done
  return 0
}
if [ "${DOC[ACTION]}" = read ]; then
  init=-
  f=$ROOT/etc/iscsi/initiatorname.iscsi
  if [[ -f $f && ! -L $f ]]; then
    while IFS= read -r line || [ -n "$line" ]; do
      case $line in
        InitiatorName=*)
          v=${line#InitiatorName=}
          if [[ $v =~ ^iqn\.[0-9]{4}-[0-9]{2}\.[A-Za-z0-9.-]+(:[A-Za-z0-9.:_-]{1,200})?$ ]]; then init=$v; fi ;;
      esac
    done < "$f"
  fi
  printf 'initiator %s\n' "$init"
  while IFS= read -r h; do
    if _read1 "$ROOT/sys/class/fc_host/$h/port_name" && [[ $R =~ ^0x[0-9a-fA-F]{16}$ ]]; then
      printf 'fcport %s %s\n' "$h" "$R"
    fi
  done < <(_fc_hosts)
  _sessions
  for t in "${targets[@]}"; do
    _record "${t%@*}" "${t##*@}"
    printf 'record %s %s auth %s startup %s rt %s\n' "$t" "$REC" "$AUTH" "$START" "$RTO"
    printf 'session %s %s\n' "$t" "$(_sessions_of "${t%@*}" "${t##*@}")"
  done
  for w in "${wwids[@]}"; do
    if _listed "$w"; then printf 'wwid %s listed\n' "$w"; else printf 'wwid %s absent\n' "$w"; fi
    _map "$w"
  done
  M=$ROOT/etc/multipath.conf
  if [[ -f $M && ! -L $M ]]; then s=$(sha256sum < "$M"); printf 'mpconf %s\n' "${s%% *}"; else printf 'mpconf absent\n'; fi
  for f in "$ROOT"/etc/multipath/conf.d/*.conf; do
    [[ -f $f && ! -L $f ]] || continue
    n=${f##*/}
    [[ $n =~ ^[A-Za-z0-9._-]{1,64}$ ]] || continue
    s=$(sha256sum < "$f")
    printf 'mpconfd %s %s\n' "$n" "${s%% *}"
  done
  _end ok 0
fi
for t in "${targets[@]}"; do [ -n "${RTO_OF[$t]+x}" ] || _refuse "RT names no replacement timeout for $t"; done
added=()
for t in "${targets[@]}"; do
  iqn=${t%@*}; portal=${t##*@}
  _record "$iqn" "$portal"
  [ "$REC" = absent ] || continue
  _bounded 30 iscsiadm -m node -o new -T "$iqn" -p "$portal" -I default
  [ "$RC" = 0 ] || _fail "the iSCSI record of $t could not be made (exit $RC)"
  for kv in node.startup=manual "node.session.timeo.replacement_timeout=${RTO_OF[$t]}"; do
    _bounded 30 iscsiadm -m node -T "$iqn" -p "$portal" -I default -o update -n "${kv%%=*}" -v "${kv#*=}"
    [ "$RC" = 0 ] || _fail "${kv%%=*} of the iSCSI record of $t could not be set (exit $RC)"
  done
  # read back as open-iscsi keeps it: a record stored for another interface or portal group
  # would leave the node without it at the next boot
  _record "$iqn" "$portal"
  if [ "$REC" != present ] || [ "$START" != manual ] || [ "$RTO" != "${RTO_OF[$t]}" ]; then
    _fail "the iSCSI record of $t does not read back as it was written"
  fi
  printf 'added record %s\n' "$t"
  added+=("record $t")
done
_sessions
for t in "${targets[@]}"; do
  iqn=${t%@*}; portal=${t##*@}
  n=$(_sessions_of "$iqn" "$portal")
  if [ "$n" != - ] && [ "$n" -gt 0 ]; then printf 'login %s ok\n' "$t"; continue; fi
  _bounded 30 iscsiadm -m node -T "$iqn" -p "$portal" -I default --login
  if [ "$RC" = 0 ]; then
    printf 'login %s ok\n' "$t"
  else
    printf '%s' "$OUT" | _log
    printf 'login %s failed %s\n' "$t" "$RC"
  fi
done
if [ "${DOC[PVE_MP]}" = 0 ]; then
  for w in "${wwids[@]}"; do
    if _listed "$w"; then continue; fi
    _bounded 30 multipath -a "$w"
    [ "$RC" = 0 ] || _fail "multipath -a $w ended with exit $RC"
    printf 'added wwid %s\n' "$w"
    added+=("wwid $w")
  done
fi
if [ "${DOC[FC]}" = 1 ]; then
  while IFS= read -r h; do
    s=$ROOT/sys/class/scsi_host/$h/scan
    if [ -w "$s" ]; then
      printf '%s\n' '- - -' > "$s" || true
      printf 'rescan %s\n' "$h"
    fi
  done < <(_fc_hosts)
fi
for w in "${wwids[@]}"; do
  if ! _dm_of "$w"; then _bounded 30 multipath "$w"; fi
done
stop=$((SECONDS + 120))
while :; do
  short=0
  for w in "${wwids[@]}"; do
    if ! _paths "$w" || [ "$ACT" -lt "${WANT[$w]}" ]; then short=1; fi
  done
  [ "$short" = 1 ] || break
  [ "$SECONDS" -lt "$stop" ] || break
  sleep 3
done
if [ "${#added[@]}" -gt 0 ]; then
  # what this node had added before, then what it added now; a note an older node bundle left
  # in /var/lib/pegaprox comes along and goes from there
  NOTE=$STATE/ocfs2-san-added
  _at "$NOTE"
  [ -z "$UNSAFE" ] || _fail "${UNSAFE#"$ROOT"} is in a directory another user than root can change"
  text=
  if [ -n "$AT" ]; then
    [[ -f $AT && ! -L $AT ]] || _fail "${AT#"$ROOT"} is not a plain file"
    text=$(cat -- "$AT") || _fail "${AT#"$ROOT"} cannot be read"
    [ -z "$text" ] || text+=$'\n'
  fi
  for a in "${added[@]}"; do text+=$a$'\n'; done
  _put "$NOTE" "$text" || _fail "$WHY"
  [ -z "$AT" ] || [ "$AT" = "$NOTE" ] || rm -f -- "$AT"
fi
for w in "${wwids[@]}"; do _map "$w"; done
[ "$short" = 0 ] || _fail "not every LUN of the domain has its paths on this node"
_end ok 0
'''

# TCP 7777 of every member from a node that is about to join: before any member changes, a
# firewall that drops o2net shows here. pve-firewall applies a new rule within 10 s
_REACH = r'''_key() {
  case $1 in
    ADDRS) echo 'list:1:254:^[0-9]{1,3}(\.[0-9]{1,3}){3}$' ;;
    WAIT) echo '^[0-9]{1,3}$' ;;
    *) return 1 ;;
  esac
}
_doc
_need ADDRS WAIT
IFS=, read -r -a addrs <<< "${DOC[ADDRS]}"
declare -A got=() why=()
stop=$((SECONDS + DOC[WAIT]))
while :; do
  left=0
  for ip in "${addrs[@]}"; do
    [ "${got[$ip]:-}" != ok ] || continue
    rc=0
    # shellcheck disable=SC2016 # $1 is the inner shell's: the address goes in as an argument
    why[$ip]=$(timeout 5 bash -c 'exec 3<>"/dev/tcp/$1/7777"' _ "$ip" 2>&1 | head -n 1) || rc=$?
    case $rc in
      0) got[$ip]=ok ;;
      124) got[$ip]=timeout ;;
      *) got[$ip]=refused ;;
    esac
    [ "${got[$ip]}" = ok ] || left=$((left + 1))
  done
  [ "$left" -gt 0 ] || break
  [ "$SECONDS" -lt "$stop" ] || break
  sleep 2
done
bad=0
for ip in "${addrs[@]}"; do
  if [ "${got[$ip]}" != ok ] && [ -n "${why[$ip]}" ]; then printf 'log %s\n' "$(_safe "$ip: ${why[$ip]}")"; fi
  printf 'reach %s %s\n' "$ip" "${got[$ip]}"
  [ "${got[$ip]}" = ok ] || bad=1
done
[ "$bad" = 0 ] || _fail "TCP 7777 of a node of the domain cannot be reached from here"
_end ok 0
'''

_GROW = r'''_key() {
  case $1 in
    ACTION) echo '^(measure|rescan|resize|tunefs)$' ;;
    WWID) echo "$RX_WWID" ;;
    STOREID) echo "$RX_STOREID" ;;
    UUID) echo '^[0-9A-F]{32}$' ;;
    BLOCKS) echo '^[1-9][0-9]{0,13}$' ;;
    SINCE) echo '^[0-9]{1,12}$' ;;
    TIMEOUT) echo '^[1-9][0-9]{0,4}$' ;;
    *) return 1 ;;
  esac
}
_doc
_need ACTION WWID STOREID UUID
A=${DOC[ACTION]}
WWID=${DOC[WWID]}
ID=${DOC[STOREID]}
case $ID in domain|bundle) _refuse "$ID is no datastore id" ;; esac
if [ "$A" = tunefs ]; then _need BLOCKS TIMEOUT; fi
MP=/mnt/pve/$ID
DEV=$BYID$WWID
_dm_of "$WWID" || _fail "$WWID has no multipath map on this node"
DMDEV=; IFS= read -r DMDEV 2>/dev/null < "$ROOT/sys/block/$DM/dev" || true
# the map's name as multipathd keeps it: with friendly names it is no WWID, so it is looked
# up by the WWID and held against the dm node, never taken for granted
# shellcheck disable=SC2317,SC2329 # through _bounded
_maps() { multipathd show maps raw format '%n %w'; }
# shellcheck disable=SC2317,SC2329
_paths() { multipathd show paths raw format '%m %d %t %T'; }
_bounded 20 _maps
if [ "$RC" != 0 ] || [ "$CUT" != 0 ]; then _fail "multipathd did not list its maps (exit $RC)"; fi
NAME=
while read -r n w _; do
  [ "${w:-}" = "$WWID" ] || continue
  [ -z "$NAME" ] || _fail "multipathd lists $WWID twice"
  NAME=$n
done <<< "$OUT"
[[ $NAME =~ ^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$ ]] || _fail "multipathd names no map for $WWID"
dmname=; IFS= read -r dmname 2>/dev/null < "$ROOT/sys/block/$DM/dm/name" || true
[ "$dmname" = "$NAME" ] || _fail "the map $NAME of $WWID is not $DM"
declare -a PDEV=() PST=() PCK=()
_list_paths() {
  local m d t c
  PDEV=(); PST=(); PCK=()
  _bounded 20 _paths
  if [ "$RC" != 0 ] || [ "$CUT" != 0 ]; then _fail "multipathd did not list its paths (exit $RC)"; fi
  while read -r m d t c _; do
    [ "${m:-}" = "$NAME" ] || continue
    [[ $d =~ ^[A-Za-z0-9._-]{1,32}$ ]] || _fail "multipathd lists a path of $NAME that is no device name"
    PDEV+=("$d"); PST+=("${t:-?}"); PCK+=("${c:-?}")
  done <<< "$OUT"
  [ "${#PDEV[@]}" -gt 0 ] || _fail "multipathd lists no path of $NAME"
}
_word() {
  if [[ $1 =~ ^[a-z][a-z/_-]{0,19}$ ]]; then printf '%s' "$1"; else printf 'other'; fi
}
# every path active and its checker ready, at least two of them
_paths_sound() {
  local i
  [ "${#PDEV[@]}" -ge 2 ] || return 1
  for i in "${!PDEV[@]}"; do
    if [ "${PST[$i]}" != active ] || [ "${PCK[$i]}" != ready ]; then return 1; fi
  done
}
MOUNT=none
MAJMIN=-
_mount_state() {
  local line t o
  MOUNT=none; MAJMIN=-
  line=$(findmnt -rn -o FSTYPE,MAJ:MIN,OPTIONS --mountpoint "$MP" 2>/dev/null || true)
  read -r t MAJMIN o <<< "$line"
  if [ "${t:-}" != ocfs2 ]; then MOUNT=none; MAJMIN=-; return 0; fi
  case ,${o:-}, in *,ro,*) MOUNT=ro ;; *) MOUNT=rw ;; esac
  [[ ${MAJMIN:-} =~ ^[0-9]{1,5}:[0-9]{1,8}$ ]] || MAJMIN=-
}
FSUUID=-
RECOVERY=unknown
# the volume behind this map in debugfs: its UUID and the nodes it recovers
_fs_state() {
  local f id u rec want
  FSUUID=-; RECOVERY=unknown
  want=${DMDEV/:/,}
  for f in "$ROOT"/sys/kernel/debug/ocfs2/*/fs_state; do
    [ -f "$f" ] || continue
    _bounded 5 cat -- "$f"
    [ "$RC" = 0 ] || continue
    id=$(printf '%s' "$OUT" | sed -n 's/^[[:space:]]*Device => Id: \([0-9]\{1,5\},[0-9]\{1,8\}\)[[:space:]].*/\1/p' | head -n 1)
    if [ -z "$want" ] || [ "$id" != "$want" ]; then continue; fi
    u=$(printf '%s' "$OUT" | sed -n 's/^.*Uuid: \([0-9A-F]\{32\}\)[[:space:]].*$/\1/p' | head -n 1)
    rec=$(printf '%s' "$OUT" | sed -n 's/^[[:space:]]*Recovery => Pid: -\{0,1\}[0-9]\{1,10\}[[:space:]]*Nodes: \(.*\)$/\1/p' | head -n 1)
    [ -n "$u" ] && FSUUID=$u
    rec=${rec//,/ }
    # only the kernel's own None is none: a Recovery line not there or not read stays unknown
    if [ "$rec" = None ]; then
      RECOVERY=none
    elif [[ $rec =~ ^[0-9]{1,3}( [0-9]{1,3}){0,63}$ ]]; then
      RECOVERY=$rec
    fi
    return 0
  done
}
# shellcheck disable=SC2317,SC2329 # through _bounded
_df() { df -B1 --output=size,used -- "$MP"; }
# the newest kernel lines that match $1, one more than a grow judges: the lines since the time
# given are whole when the oldest of them is older. They are picked before _bounded caps what
# it keeps, the whole log is past 64 KiB seconds after boot
# shellcheck disable=SC2317,SC2329
_dmesg() {
  local -a st
  dmesg --time-format iso 2>/dev/null | grep -a -E -e "$1" | tail -n 201 | cut -c1-300
  st=("${PIPESTATUS[@]}")
  [ "${st[0]}" = 0 ] && [ "${st[1]}" -le 1 ] && [ "${st[2]}" = 0 ] && [ "${st[3]}" = 0 ]
}
_facts() {
  local i size used t line n=0 o=0 k since=${DOC[SINCE]:-0} at rx m=0 first=
  printf 'clock %s\n' "$(date +%s)"
  printf 'map %s %s %s\n' "$NAME" "$DM" "$(_bytes_of "$DM")"
  for i in "${!PDEV[@]}"; do
    printf 'path %s %s %s %s\n' "${PDEV[$i]}" "$(_word "${PST[$i]}")" "$(_word "${PCK[$i]}")" "$(_bytes_of "${PDEV[$i]}")"
  done
  _mount_state
  printf 'mount %s %s\n' "$MOUNT" "$MAJMIN"
  _fs_state
  printf 'fs %s\n' "$FSUUID"
  printf 'recovery %s\n' "$RECOVERY"
  if [ "$MOUNT" = none ]; then
    printf 'df unknown\n'
  else
    _bounded 8 _df
    read -r size used <<< "$(printf '%s' "$OUT" | sed -n '2p')"
    if [ "$RC" = 0 ] && [[ ${size:-} =~ ^[0-9]{1,19}$ ]] && [[ ${used:-} =~ ^[0-9]{1,19}$ ]]; then
      printf 'df %s %s\n' "$size" "$used"
    else
      printf 'df unknown\n'
    fi
  fi
  t=0
  pgrep -x tunefs.ocfs2 >/dev/null 2>&1 || t=$?
  case $t in 0) printf 'tunefsproc running\n' ;; 1) printf 'tunefsproc none\n' ;; *) printf 'tunefsproc unknown\n' ;; esac
  rx="beyond end of device|ocfs2.*ERROR|OCFS2.*ERROR|I/O error, dev ${DM}[^0-9]"
  _bounded 10 _dmesg "$rx"
  if [ "$RC" != 0 ] || [ "$CUT" != 0 ]; then
    printf 'kmsg unknown\n'
  else
    # dmesg dates its lines from the monotonic clock, the kernel stamps them with cpu_clk: on a
    # long-running VM the dates run early by seconds, so they are put right before the compare
    local drift
    drift=$({ head -n 12 "$ROOT/sys/kernel/debug/sched/debug" 2>/dev/null || true; } |
      awk -F': *' '$1 ~ /^ktime/ { k = $2 } $1 ~ /^cpu_clk/ { c = $2 } END { if (k != "" && c != "") printf "%d", (k - c) / 1000 }')
    [[ $drift =~ ^-?[0-9]{1,9}$ ]] || drift=0
    local -a hits=()
    while IFS= read -r line; do
      [[ $line =~ $rx ]] || continue
      m=$((m + 1))
      k=0
      _orphan "$line" || k=$?
      at=$(date -d "${line%% *}" +%s 2>/dev/null || echo 0)
      if ! [[ $at =~ ^[0-9]{1,12}$ ]]; then continue; fi
      at=$((at + drift))
      [ -n "$first" ] || first=$at
      if [ "$at" -lt "$since" ]; then continue; fi
      # a refused orphan and its status line are a note, no error of the device
      case $k in 0) o=$((o + 1)); continue ;; 2) continue ;; esac
      n=$((n + 1))
      [ "${#hits[@]}" -ge 5 ] || hits+=("$line")
    done <<< "$OUT"
    # all 201 there: older ones may have dropped, which only matters when they could be newer
    # than the time given
    if [ "$m" -gt 200 ] && { [ -z "$first" ] || [ "$first" -ge "$since" ]; }; then
      printf 'kmsg unknown\n'
    else
      printf 'kmsg %s\n' "$n"
      printf 'kmsgorphan %s\n' "$o"
      for line in "${hits[@]}"; do printf 'kmsgline %s\n' "$(_safe "$line")"; done
    fi
  fi
  printf 'kernel %s\n' "$(_safe "$(uname -r 2>/dev/null || echo -)")"
}
# shellcheck disable=SC2317,SC2329 # through _bounded
_rescan() { printf '1\n' > "$ROOT/sys/block/$1/device/rescan"; }
_list_paths
case $A in
  rescan)
    for d in "${PDEV[@]}"; do
      [[ $d =~ ^sd[a-z]{1,4}$ ]] || _refuse "the path $d of $NAME is no SCSI disk; PegaProx rescans SCSI paths only"
    done
    for d in "${PDEV[@]}"; do
      _bounded 30 _rescan "$d"
      [ "$RC" = 0 ] || _fail "the rescan of $d did not end within 30 s (exit $RC)"
      printf 'rescanned %s %s\n' "$d" "$(_bytes_of "$d")"
    done
    _list_paths ;;
  resize)
    _paths_sound || _refuse "not every path of $NAME is active and ready, or it has fewer than two"
    want=
    for d in "${PDEV[@]}"; do
      b=$(_bytes_of "$d")
      [ -n "$want" ] || want=$b
      [ "$b" = "$want" ] || _refuse "the paths of $NAME do not agree on the size of the LUN"
    done
    [ "$want" -gt "$(_bytes_of "$DM")" ] || _refuse "the paths of $NAME are not larger than its map"
    _bounded 60 multipathd resize map "$NAME"
    if [ "$RC" != 0 ] || ! printf '%s' "$OUT" | grep -qx ok; then
      printf '%s' "$OUT" | _log
      _fail "multipathd resize map $NAME did not answer ok (exit $RC)"
    fi
    printf 'resized %s\n' "$(_bytes_of "$DM")"
    _list_paths ;;
  tunefs)
    # everything once more right before: what the plan and the job saw may have changed
    _paths_sound || _refuse "not every path of $NAME is active and ready, or it has fewer than two"
    B=${DOC[BLOCKS]}
    [ "$(_bytes_of "$DM")" -ge $((B * 4096)) ] || _refuse "the map of $NAME is smaller than the size asked for"
    _mount_state
    [ "$MOUNT" = rw ] || _refuse "$MP is not mounted read-write here"
    [ "$MAJMIN" = "$DMDEV" ] || _refuse "$MP is not mounted from $NAME"
    _fs_state
    [ "$FSUUID" = "${DOC[UUID]}" ] || _refuse "the filesystem on $NAME is not the one of $ID"
    if pgrep -x tunefs.ocfs2 >/dev/null 2>&1; then _refuse "tunefs.ocfs2 runs on this node already"; fi
    # shellcheck disable=SC2317,SC2329 # through _bounded
    _tune() { tunefs.ocfs2 -S "$DEV" "${DOC[BLOCKS]}" 2>&1; }
    printf 'tunefs start\n'
    _bounded "${DOC[TIMEOUT]}" _tune
    if [ "$RC" = 124 ]; then
      printf 'tunefs timeout\n'
      _fail "tunefs.ocfs2 did not end within ${DOC[TIMEOUT]} s; it may still run, the filesystem grows group by group"
    fi
    TRC=$RC
    printf 'tunefs rc %s\n' "$TRC"
    printf '%s' "$OUT" | _log
    _bounded 30 debugfs.ocfs2 -R 'stat //global_bitmap' "$DEV"
    cl=$(printf '%s' "$OUT" | sed -n 's/^[[:space:]]*Bitmap Total: \([0-9]\{1,12\}\)[[:space:]].*/\1/p' | head -n 1)
    if [ -n "$cl" ]; then printf 'clusters %s\n' "$cl"; fi
    if [ "$TRC" != 0 ]; then
      # one that did not end cleanly leaves its lock domain in dlmfs, which kept the node in the
      # DLM domain after the unmount of the next filesystem check; tunefs.ocfs2 itself takes it
      # away at its end, and so does o2cb when it goes offline
      _dlmfs_clear "${DOC[UUID]}"
      printf 'dlmfs %s\n' "$DLMFS_DID"
      [ -z "$DLMFS_LEFT" ] || printf 'log %s\n' "$(_safe "${DLMFS_LEFT#: }")"
      _fail "tunefs.ocfs2 ended with exit $TRC"
    fi
    [ -n "$cl" ] || _fail "tunefs.ocfs2 ended, but debugfs.ocfs2 did not tell the size it left" ;;
esac
_facts
_end ok 0
'''

# the fast clone: images of a stopped VM reflinked into the directory of a VM PegaProx made
# empty a moment ago, under Proxmox VE's own config lock of the source. A refusal starts
# with its code; what this run made goes again on any way out but the last line
_CLONE = r'''_key() {
  case $1 in
    VMID|NEWID) echo '^[1-9][0-9]{0,8}$' ;;
    STOREID) echo "$RX_STOREID" ;;
    UUID) echo '^[0-9A-F]{32}$' ;;
    CONF_SHA1|NEW_SHA1) echo '^[0-9a-f]{40}$' ;;
    NEW_NODE) echo '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$' ;;
    FILES) echo 'list:1:16:^(vm|base)-[0-9]{1,9}-disk-[0-9]{1,3}\.(qcow2|raw)/vm-[0-9]{1,9}-disk-[0-9]{1,3}\.(qcow2|raw)$' ;;
    TAG) echo '^[0-9a-f]{16}$' ;;
    *) return 1 ;;
  esac
}
_doc
_need VMID NEWID STOREID UUID CONF_SHA1 NEW_NODE NEW_SHA1 FILES TAG
VMID=${DOC[VMID]}; NEWID=${DOC[NEWID]}; ID=${DOC[STOREID]}; TAG=${DOC[TAG]}
case $ID in domain|bundle) _refuse "bad_name $ID is no datastore id" ;; esac
[ "$VMID" != "$NEWID" ] || _refuse "bad_name the clone needs an id of its own"
IFS=, read -r -a PAIRS <<< "${DOC[FILES]}"
declare -A SEEN=()
for pr in "${PAIRS[@]}"; do
  s=${pr%%/*}; d=${pr#*/}
  v=${s#*-}; v=${v%%-disk-*}
  n=${d#vm-}; n=${n%%-disk-*}
  [ "$v" = "$VMID" ] || _refuse "bad_name $s is no image of VM $VMID"
  [ "$n" = "$NEWID" ] || _refuse "bad_name $d is no image of VM $NEWID"
  [ "${s##*.}" = "${d##*.}" ] || _refuse "bad_name $s and $d are not of one format"
  [ -z "${SEEN[$d]+x}" ] || _refuse "bad_name $d is named twice"
  SEEN[$d]=1
done
MP=/mnt/pve/$ID
_mounted "$MP" || _refuse "not_mounted $MP is no OCFS2 mount on this node"
OPTS=$(findmnt -rn -o OPTIONS --mountpoint "$MP" 2>/dev/null) || OPTS=
case ,$OPTS, in *,ro,*) _refuse "read_only $MP is mounted read-only on this node" ;; esac
# the refcount tree a reflink needs: incompat bit 0x1000 of the mounted filesystem
_bounded 10 head -c 16384 "$ROOT/sys/kernel/debug/ocfs2/${DOC[UUID]}/fs_state"
INC=$(printf '%s' "$OUT" | sed -n 's/^ *Features => .*Incompat: \(0x[0-9A-Fa-f]\{1,8\}\).*/\1/p' | head -n 1)
[[ $RC = 0 && -n $INC ]] || _refuse "features_unknown the features of $ID cannot be read on this node"
(( 16#${INC#0x} & 0x1000 )) || _refuse "no_refcount $ID was formatted without the refcount feature"
CONF=$ROOT/etc/pve/local/qemu-server/$VMID.conf
NEWCONF=$ROOT/etc/pve/nodes/${DOC[NEW_NODE]}/qemu-server/$NEWID.conf
[[ -f $CONF && ! -L $CONF ]] || _refuse "not_on_this_node VM $VMID has no config on this node"
[[ -f $NEWCONF && ! -L $NEWCONF ]] || _refuse "new_vm_changed VM $NEWID has no config on ${DOC[NEW_NODE]}"
# what Proxmox VE's start, migrate and config writes of the source wait for as well
LOCKD=$ROOT/var/lock/qemu-server
[ -d "$LOCKD" ] || mkdir -m 0755 -- "$LOCKD" 2>/dev/null || true
exec {LK}>>"$LOCKD/lock-$VMID.conf" || _refuse "vm_busy the config lock of VM $VMID cannot be opened"
flock -w 60 "$LK" || _refuse "vm_busy VM $VMID stays locked by another task"
SUM=$(sha1sum < "$CONF") || SUM=
[ "${SUM%% *}" = "${DOC[CONF_SHA1]}" ] || _refuse "config_changed the config of VM $VMID changed since it was read"
SUM=$(sha1sum < "$NEWCONF") || SUM=
[ "${SUM%% *}" = "${DOC[NEW_SHA1]}" ] || _refuse "new_vm_changed VM $NEWID is no longer the empty VM PegaProx made"
_bounded 30 qm status "$VMID"
[[ $RC = 0 && ${OUT%%$'\n'*} = 'status: stopped' ]] || _refuse "vm_not_stopped VM $VMID is not stopped"
SRC=$ROOT$MP/images/$VMID
DST=$ROOT$MP/images/$NEWID
[[ -d $SRC && ! -L $SRC ]] || _refuse "no_source_dir $MP/images/$VMID is no directory"
MADE=()
MADE_DIR=0
# never prints: the end line may be out already
# shellcheck disable=SC2317,SC2329 # through the trap
_undo() {
  local f
  for f in "${MADE[@]}"; do rm -f -- "$f"; done
  if [ "$MADE_DIR" = 1 ]; then rmdir -- "$DST" 2>/dev/null || true; fi
}
trap _undo EXIT
# as Proxmox VE's vdisk_alloc makes it; the images keep the mode of their source
if [ ! -e "$DST" ] && [ ! -L "$DST" ]; then
  mkdir -m 0740 -- "$DST" || _fail "$MP/images/$NEWID could not be made"
  MADE_DIR=1
fi
[[ -d $DST && ! -L $DST ]] || _refuse "dst_dir_bad $MP/images/$NEWID is no directory"
# shellcheck disable=SC2317,SC2329 # through _bounded
_cp() { cp --reflink=always --preserve=mode -- "$1" "$2" 2>&1; }
for pr in "${PAIRS[@]}"; do
  s=${pr%%/*}; d=${pr#*/}
  src=$SRC/$s; dst=$DST/$d; tmp=$DST/.pp-clone-$TAG-$d
  [[ -f $src && ! -L $src ]] || _refuse "src_missing $s is no regular file of VM $VMID"
  [[ ! -e $dst && ! -L $dst ]] || _refuse "exists $d is there already"
  # the format the name says, as Proxmox VE opens it: a raw image that holds a qcow2 header of
  # the guest's is not probed as one (FILES allows qcow2 and raw alone)
  _bounded 20 qemu-img info -U -f "${s##*.}" --output=json -- "$src"
  [ "$RC" = 0 ] || _refuse "image_unreadable qemu-img cannot read $s as ${s##*.}"
  case $OUT in *'"backing-filename"'*) _refuse "backing_file $s has a backing file (a linked clone)" ;; esac
  printf '%s' "$OUT" | grep -Eq "\"format\": *\"${s##*.}\"" || _refuse "format_differs $s is no ${s##*.} image"
  MADE+=("$tmp")
  _bounded 60 _cp "$src" "$tmp"
  if [ "$RC" != 0 ]; then
    case $OUT in *'Operation not supported'*|*'Invalid cross-device link'*) _refuse "reflink_unsupported cp cannot reflink $s here" ;; esac
    _fail "cp --reflink of $s ended with exit $RC: $(_safe "${OUT%%$'\n'*}")"
  fi
  ln -- "$tmp" "$dst" || _fail "$d could not be linked into place"
  MADE+=("$dst")
  rm -f -- "$tmp"
  INFO=$(stat -c '%s %i' -- "$dst") || _fail "$d cannot be read back"
  printf 'cloned %s %s\n' "$d" "$INFO"
done
MADE=()
MADE_DIR=0
_end ok 0
'''

# Who waits for which cluster lock, and who holds it. Nothing here writes: debugfs.ocfs2 opens
# the LUN read-only, and locking_filter, which would change what every admin sees, stays as it is
_LOCKS = r'''_key() {
  case $1 in
    ACTION) echo '^(waiters|owners)$' ;;
    STOREID) echo "$RX_STOREID" ;;
    WWID) echo "$RX_WWID" ;;
    UUID) echo '^[0-9A-F]{32}$' ;;
    NAMES) echo 'list:1:8:^[A-Z][0-9A-Fa-f]{6,40}$' ;;
    *) return 1 ;;
  esac
}
_doc
_need ACTION STOREID WWID UUID
ID=${DOC[STOREID]}
case $ID in domain|bundle) _refuse "$ID is no datastore id" ;; esac
if [ "${DOC[ACTION]}" = owners ]; then
  _need NAMES
elif [ -n "${DOC[NAMES]+x}" ]; then
  _refuse "NAMES goes with owners only"
fi
command -v debugfs.ocfs2 >/dev/null 2>&1 || _fail "debugfs.ocfs2 is not installed"
_dm_of "${DOC[WWID]}" || _fail "${DOC[WWID]} is no multipath map on this node"
DEV=/dev/$DM
# the master of one lock as the DLM of this node knows it, and the queues it shows: every
# queue on the master, the own lock elsewhere
# shellcheck disable=SC2317,SC2329 # called by name below
_queues() {
  local n=$1 owner line k=0
  _bounded 4 debugfs.ocfs2 -R "dlm_locks $n" "$DEV"
  owner=$(printf '%s' "$OUT" | sed -n 's/.*Owner: *\([0-9]\{1,3\}\).*/\1/p' | head -n 1)
  if [ "$RC" != 0 ] || [ -z "$owner" ]; then
    printf 'unread %s\n' "$n"
    return 0
  fi
  printf 'owner %s %s\n' "$n" "$owner"
  while IFS= read -r line; do
    if [[ $line =~ ^[[:space:]]*(Granted|Converting|Blocked)[[:space:]]+([0-9]{1,3})[[:space:]]+(NL|CR|CW|PR|PW|EX|IV)([[:space:]]|$) ]]; then
      k=$((k + 1))
      [ "$k" -le 32 ] || break
      printf 'queue %s %s %s %s\n' "$n" "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}"
    fi
  done <<< "$OUT"
}
if [ "${DOC[ACTION]}" = owners ]; then
  IFS=, read -r -a WANT <<< "${DOC[NAMES]}"
  for n in "${WANT[@]}"; do _queues "$n"; done
  _end ok 0
fi
LS=$ROOT/sys/kernel/debug/ocfs2/${DOC[UUID]}/locking_state
[ -r "$LS" ] || _fail "${DOC[UUID]} has no lock state on this node: it is not mounted here, or debugfs is not"
# without CONFIG_OCFS2_FS_STATS every wait reads 0, which is no "nobody waits"
fs=-
k=$(uname -r 2>/dev/null || true)
if [[ $k =~ ^[A-Za-z0-9.+_~-]{1,64}$ ]] && [ -r "$ROOT/boot/config-$k" ]; then
  if grep -qs '^CONFIG_OCFS2_FS_STATS=y' "$ROOT/boot/config-$k"; then fs=1; else fs=0; fi
fi
printf 'stats %s\n' "$fs"
now=${EPOCHREALTIME//[!0-9]/}
NAMES=()
ended=0
while read -r -a f; do
  case ${f[0]:-} in
    count) printf 'count %s %s %s %s %s\n' "${f[1]:-}" "${f[2]:-}" "${f[3]:-}" "${f[4]:-}" "${f[5]:-}" ;;
    wait)
      [[ ${f[1]:-} =~ ^[A-Z][0-9A-Fa-f]{6,40}$ ]] || continue
      printf 'waiter %s %s %s %s\n' "${f[1]}" "${f[2]:-}" "${f[3]:-}" "${f[4]:-}"
      NAMES+=("${f[1]}") ;;
    end) ended=1 ;;
  esac
done < <(head -c __READ1__ -- "$LS" | awk -v now="${now:-0}" -v lim=__READ__ -v top=__WAITERS__ -v tops=1 '__AWK__')
[ "$ended" = 1 ] || _fail "the lock state could not be read to its end"
for n in ${NAMES[@]+"${NAMES[@]}"}; do
  # an inode lock: its type, 6 pad, then 16 hex digits of the block, which is the inode number
  case ${n:0:1} in
    M|W|O|D|T|F)
      if [ "${#n}" -ge 23 ]; then
        _bounded 4 debugfs.ocfs2 -R "findpath <$((16#${n:7:16}))>" "$DEV"
        p=$(printf '%s' "$OUT" | sed -n 's/^[[:space:]]*[0-9]\{1,20\}[[:space:]]\{1,\}\(\/.*\)$/\1/p' | head -n 1)
        if [ "$RC" = 0 ] && [ -n "$p" ]; then printf 'path %s %s\n' "$n" "$(_safe "$p")"; else printf 'nopath %s\n' "$n"; fi
      fi ;;
  esac
  _queues "$n"
done
_end ok 0
'''.replace('__READ1__', str(LOCKS_EXPLAIN_MAX + 1)).replace('__READ__', str(LOCKS_EXPLAIN_MAX)) \
    .replace('__WAITERS__', str(LOCK_WAITERS_EXPLAIN)).replace('__AWK__', P.LOCKSTATE_AWK)

# The offline work on a datastore held offline on every node. free: nothing on this node uses
# the volume (no mount at the mountpoint or of the map, no DLM domain of it, no fsck unit
# running), and on the node that runs the check the slot map on the LUN says no node anywhere
# has it mounted. start: the fsck unit of this very hold, on the node the hold names; it never
# stops one. status: the unit's state, the result file, how many errors of its own fsck.ocfs2
# printed in the whole log (P.FSCK_OWN_ERROR) with the first of them, and the tail of the log.
_FSCK = r'''_key() {
  case $1 in
    ACTION) echo '^(free|start|status)$' ;;
    STOREID) echo "$RX_STOREID" ;;
    WWID) echo "$RX_WWID" ;;
    UUID) echo '^[0-9A-F]{32}$' ;;
    SLOTMAP) echo '^[01]$' ;;
    OFFLINE_ID) echo '^[0-9a-f]{16}$' ;;
    *) return 1 ;;
  esac
}
_doc
_need ACTION STOREID
ID=${DOC[STOREID]}
case $ID in domain|bundle) _refuse "$ID is no datastore id" ;; esac
MP=/mnt/pve/$ID
UNIT=pegaprox-ocfs2-fsck@$ID.service
CONF=/etc/pegaprox/ocfs2/$ID.conf
RESULT=$STATE/ocfs2-fsck-$ID.result
FLOG=/var/log/pegaprox/ocfs2-fsck-$ID.log
# the active state of the fsck unit in one word; unknown when systemctl gives none
_state() {
  local s
  _bounded 20 _sc is-active -- "$UNIT"
  s=${OUT%%$'\n'*}
  [[ $s =~ ^[a-z-]{1,20}$ ]] || s=unknown
  printf '%s' "$s"
}
_runs() { case $1 in active|activating|deactivating|reloading|unknown) return 0 ;; esac; return 1; }
case ${DOC[ACTION]} in
  free)
    _need WWID UUID SLOTMAP
    WWID=${DOC[WWID]}
    UUID=${DOC[UUID]}
    t=$(findmnt -rn -o FSTYPE --mountpoint "$MP" 2>/dev/null || true)
    [ -z "$t" ] || _fail "$MP is mounted on this node ($(_safe "$t"))"
    if _dm_of "$WWID"; then
      dev=
      IFS= read -r dev 2>/dev/null < "$ROOT/sys/block/$DM/dev" || [ -n "$dev" ] || _fail "the device numbers of $DM cannot be read"
      while read -r _ _ mm _ at _; do
        [ "$mm" != "$dev" ] || _fail "$WWID is mounted on this node at $(_safe "$at")"
      done < "$ROOT/proc/self/mountinfo"
    elif [ "${DOC[SLOTMAP]}" = 1 ]; then
      _fail "the multipath map of $WWID is not there"
    fi
    # the DLM domain stays while anything of the volume is mounted, whatever the device, and
    # while dlmfs holds a lock domain of it that a tool left
    if [ -e "$ROOT/sys/kernel/debug/o2dlm/$UUID" ]; then
      _dlmfs_left "$UUID" || true
      _fail "this node is still in the DLM domain of $ID$DLMFS_LEFT"
    fi
    s=$(_state)
    ! _runs "$s" || _fail "$UNIT is $s"
    if [ "${DOC[SLOTMAP]}" = 1 ]; then
      _bounded 20 mounted.ocfs2 -f "$BYID$WWID"
      row=$(printf '%s' "$OUT" | sed -n '2p')
      hdr=$(printf '%s' "$OUT" | sed -n '1p')
      col=${hdr%%Nodes*}
      if [ "$RC" = 124 ]; then
        _fail "the slot map of $WWID could not be read: mounted.ocfs2 -f gave no answer within 20 s"
      elif [ "$RC" != 0 ] || [ "$col" = "$hdr" ] || [ -z "$row" ]; then
        _fail "the slot map of $WWID could not be read (exit $RC)"
      fi
      nodes=${row:${#col}}
      nodes=${nodes%"${nodes##*[![:space:]]}"}
      [ "$nodes" = 'Not mounted' ] || _fail "$ID is mounted on $(_safe "$nodes")"
    fi
    printf 'free %s\n' "$ID"
    _end ok 0 ;;
  start)
    _need OFFLINE_ID
    OID=${DOC[OFFLINE_ID]}
    HOST=$(hostname -s 2>/dev/null || true)
    [[ $HOST =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$ ]] || _refuse "the short host name of this node is not one Proxmox VE takes"
    if [ ! -f "$ROOT$CONF" ] || [ -L "$ROOT$CONF" ]; then _refuse "$CONF is missing"; fi
    ids=0; nodes=0; node=; n=0
    while IFS= read -r line || [ -n "$line" ]; do
      n=$((n + 1))
      [ "$n" -le 200 ] || _refuse "$CONF is longer than PegaProx writes it"
      case $line in
        OFFLINE_ID=*) ids=$((ids + 1)); [ "${line#OFFLINE_ID=}" = "$OID" ] || _refuse "$CONF holds $ID offline under another hold" ;;
        FSCK_NODE=*) nodes=$((nodes + 1)); node=${line#FSCK_NODE=} ;;
      esac
    done < "$ROOT$CONF"
    if [ "$ids" != 1 ] || [ "$nodes" != 1 ]; then _refuse "$CONF does not hold $ID offline for a check"; fi
    [ "$node" = "$HOST" ] || _refuse "the check of $ID is for $(_safe "$node"), this is $HOST"
    s=$(_state)
    ! _runs "$s" || _refuse "$UNIT is $s already"
    _bounded 20 _sc reset-failed -- "$UNIT"
    _bounded 30 _sc start --no-block -- "$UNIT"
    if [ "$RC" != 0 ]; then
      printf '%s' "$OUT" | _log
      _fail "systemctl start of $UNIT ended with exit $RC"
    fi
    printf 'started %s\n' "$ID"
    printf 'unit %s\n' "$(_state)"
    _end ok 0 ;;
  status)
    printf 'unit %s\n' "$(_state)"
    # a result in a directory another user than root can change is none: that user could
    # have put it there (STATE=done with the hold's id, which the hold tells anyone)
    _at "$RESULT"
    if [ -n "$AT" ] && [ -f "$AT" ] && [ ! -L "$AT" ]; then
      n=0
      while IFS= read -r line || [ -n "$line" ]; do
        n=$((n + 1))
        [ "$n" -le 16 ] || _fail "${AT#"$ROOT"} is longer than the fsck unit writes it"
        [[ $line =~ ^[A-Z][A-Z0-9_]{0,31}=[[:print:]]{0,__REASON_MAX__}$ ]] || _fail "line $n of ${AT#"$ROOT"} is none the fsck unit writes"
        printf 'result %s\n' "$line"
      done < <(head -c 4096 -- "$AT")
    else
      printf 'noresult\n'
    fi
    if [ -f "$ROOT$FLOG" ]; then
      # the errors fsck.ocfs2 printed of its own, besides the problems it asked about: the
      # unit counts only those, and the tail below may not reach back to them
      c=$(grep -c -E -e '__OWN__' -- "$ROOT$FLOG" 2>/dev/null) || true
      case $c in ''|*[!0-9]*) c=- ;; esac
      printf 'ownerrs %s\n' "$c"
      while IFS= read -r line; do
        printf 'ownerr %s\n' "$(_safe "${line:0:__OWN_LINE__}")"
      done < <(grep -m __OWN_NAMED__ -E -e '__OWN__' -- "$ROOT$FLOG" 2>/dev/null || true)
      tail -n 30 -- "$ROOT$FLOG" 2>/dev/null | _log
    fi
    _end ok 0 ;;
esac
'''.replace('__REASON_MAX__', str(P.FSCK_REASON_MAX)).replace('__OWN_NAMED__', str(P.FSCK_OWN_NAMED)) \
    .replace('__OWN_LINE__', str(P.FSCK_OWN_LINE_MAX)).replace('__OWN__', P.FSCK_OWN_ERROR)

# More node slots on a datastore that no node has mounted: tunefs.ocfs2 -N on the one node
# the job picked, after the same proof the fsck unit asks for (map, superblock, no mount here,
# no DLM domain, o2cb online, the slot map naming no node). It prints the count before and
# the count read back; the check afterwards is the fsck unit's, in check mode.
_SLOTS = r'''_key() {
  case $1 in
    ACTION) echo '^set$' ;;
    STOREID) echo "$RX_STOREID" ;;
    WWID) echo "$RX_WWID" ;;
    UUID) echo '^[0-9A-F]{32}$' ;;
    CLUSTER) echo "$RX_CLUSTER" ;;
    SLOTS) echo '^[1-9][0-9]{0,2}$' ;;
    *) return 1 ;;
  esac
}
_doc
_need ACTION STOREID WWID UUID CLUSTER SLOTS
ID=${DOC[STOREID]}
WWID=${DOC[WWID]}
UUID=${DOC[UUID]}
CLUSTER=${DOC[CLUSTER]}
SLOTS=${DOC[SLOTS]}
case $ID in domain|bundle) _refuse "$ID is no datastore id" ;; esac
if [ "$SLOTS" -lt 2 ] || [ "$SLOTS" -gt 255 ]; then _refuse "a datastore takes 2 to 255 node slots"; fi
MP=/mnt/pve/$ID
DEV=$BYID$WWID
_dm_of "$WWID" || _refuse "the multipath map of $WWID is not there"
dev=
IFS= read -r dev 2>/dev/null < "$ROOT/sys/block/$DM/dev" || [ -n "$dev" ] || _refuse "the device numbers of $DM cannot be read"
t=$(findmnt -rn -o FSTYPE --mountpoint "$MP" 2>/dev/null || true)
[ -z "$t" ] || _refuse "$MP is mounted on this node"
while read -r _ _ mm _ at _; do
  [ "$mm" != "$dev" ] || _refuse "$WWID is mounted on this node at $(_safe "$at")"
done < "$ROOT/proc/self/mountinfo"
if [ -e "$ROOT/sys/kernel/debug/o2dlm/$UUID" ]; then
  _dlmfs_left "$UUID" || true
  _refuse "this node is still in the DLM domain of $ID$DLMFS_LEFT"
fi
[ -d "$ROOT/sys/kernel/config/cluster/$CLUSTER" ] || _refuse "o2cb runs no cluster $CLUSTER on this node"
rc=0
_sb "$DEV" || rc=$?
[ "$rc" = 0 ] || _refuse "the superblock of $WWID cannot be read"
read -r st cl fl uu _ <<< "$SB"
[ "$st $cl $fl $uu" = "o2cb $CLUSTER G $UUID" ] || _refuse "$WWID does not carry $UUID of $CLUSTER with global heartbeat"
_bounded 20 mounted.ocfs2 -f "$DEV"
row=$(printf '%s' "$OUT" | sed -n '2p')
hdr=$(printf '%s' "$OUT" | sed -n '1p')
col=${hdr%%Nodes*}
if [ "$RC" = 124 ]; then
  _refuse "the slot map of $WWID could not be read: mounted.ocfs2 -f gave no answer within 20 s"
elif [ "$RC" != 0 ] || [ "$col" = "$hdr" ] || [ -z "$row" ]; then
  _refuse "the slot map of $WWID could not be read (exit $RC)"
fi
nodes=${row:${#col}}
nodes=${nodes%"${nodes##*[![:space:]]}"}
[ "$nodes" = 'Not mounted' ] || _refuse "$ID is mounted on $(_safe "$nodes")"
N=
_count() {
  N=
  _bounded 30 debugfs.ocfs2 -R stats "$DEV"
  [ "$RC" = 0 ] || return 1
  N=$(printf '%s' "$OUT" | sed -n 's/^[[:space:]]*Max Node Slots: \([0-9]\{1,3\}\)$/\1/p' | head -n 1)
  [ -n "$N" ]
}
_count || _refuse "the node slots of $WWID cannot be read"
printf 'before %s\n' "$N"
if [ "$N" = "$SLOTS" ]; then
  printf 'slots %s\n' "$N"
  _end ok 0
fi
[ "$N" -lt "$SLOTS" ] || _refuse "$ID has $N node slots, more than $SLOTS"
# shellcheck disable=SC2317,SC2329 # through _bounded
_tunefs() { tunefs.ocfs2 -N "$1" "$2" 2>&1; }
printf 'tunefs start\n'
_bounded 300 _tunefs "$SLOTS" "$DEV"
trc=$RC
printf 'tunefs rc %s\n' "$trc"
printf '%s' "$OUT" | _log
if _count; then printf 'slots %s\n' "$N"; else printf 'unknown slots\n'; fi
[ "$trc" = 0 ] || _fail "tunefs.ocfs2 -N $SLOTS ended with exit $trc"
[ "$N" = "$SLOTS" ] || _fail "$ID reads back with ${N:-an unknown number of} node slots after tunefs.ocfs2"
_end ok 0
'''

# A new disk image of a VM on a datastore, made with the layout that keeps the first write into
# a cluster from filling the rest of it with zeros: 128 KiB clusters, split into subclusters.
# Only on the node that has this datastore's LUN mounted at its place, read-write; the image
# goes to a temporary name first and is linked into place, so a file of that name made
# meanwhile is never overwritten. What the step made goes again when it does not end well
_SUBDISK = r'''_key() {
  case $1 in
    STOREID) echo "$RX_STOREID" ;;
    WWID) echo "$RX_WWID" ;;
    VMID) echo '^[1-9][0-9]{0,8}$' ;;
    FILE) echo '^vm-[1-9][0-9]{0,8}-disk-[0-9]{1,3}[.]qcow2$' ;;
    SIZE) echo '^[1-9][0-9]{0,15}$' ;;
    PREALLOC) echo '^(off|metadata|falloc|full)$' ;;
    WAIT) echo '^[1-9][0-9]{0,3}$' ;;
    TAG) echo '^[0-9a-f]{16}$' ;;
    *) return 1 ;;
  esac
}
_doc
_need STOREID WWID VMID FILE SIZE PREALLOC WAIT TAG
ID=${DOC[STOREID]}; VMID=${DOC[VMID]}; FILE=${DOC[FILE]}; SIZE=${DOC[SIZE]}; PRE=${DOC[PREALLOC]}
case $ID in domain|bundle) _refuse "bad_name $ID is no datastore id" ;; esac
n=${FILE#vm-}
n=${n%%-disk-*}
[ "$n" = "$VMID" ] || _refuse "bad_name $FILE is no image of VM $VMID"
[ $((SIZE % 512)) = 0 ] || _refuse "bad_size $SIZE bytes is no whole number of sectors"
MP=/mnt/pve/$ID
_mounted "$MP" || _refuse "not_mounted $MP is no OCFS2 mount on this node"
_dm_of "${DOC[WWID]}" || _refuse "not_ours the LUN of $ID has no multipath map on this node"
DEV=
IFS= read -r DEV 2>/dev/null < "$ROOT/sys/block/$DM/dev" || [ -n "$DEV" ] || _refuse "not_ours the device numbers of $DM cannot be read"
GOT=$(findmnt -rn -o MAJ:MIN --mountpoint "$MP" 2>/dev/null) || GOT=
if [ -z "$DEV" ] || [ "$GOT" != "$DEV" ]; then _refuse "not_ours $MP is not mounted from the LUN of $ID"; fi
OPTS=$(findmnt -rn -o OPTIONS --mountpoint "$MP" 2>/dev/null) || OPTS=
case ,$OPTS, in *,ro,*) _refuse "read_only $MP is mounted read-only on this node" ;; esac
command -v qemu-img >/dev/null 2>&1 || _refuse "no_qemu_img qemu-img is not installed on this node"
DIR=$ROOT$MP/images/$VMID
DST=$DIR/$FILE
TMP=$DIR/.pp-subdisk-${DOC[TAG]}-$FILE
MADE=()
MADE_DIR=0
# never prints: the end line may be out already
# shellcheck disable=SC2317,SC2329 # through the trap
_undo() {
  local f
  for f in "${MADE[@]}"; do rm -f -- "$f"; done
  if [ "$MADE_DIR" = 1 ]; then rmdir -- "$DIR" 2>/dev/null || true; fi
}
trap _undo EXIT
# the modes Proxmox VE's vdisk_alloc gives a directory and an image (umask | 0037): 0740, 0640
if [ ! -e "$DIR" ] && [ ! -L "$DIR" ]; then
  mkdir -m 0740 -- "$DIR" || _fail "$MP/images/$VMID could not be made"
  MADE_DIR=1
fi
[[ -d $DIR && ! -L $DIR ]] || _refuse "dir_bad $MP/images/$VMID is no directory"
[[ ! -e $DST && ! -L $DST ]] || _refuse "exists $FILE is there already"
MADE+=("$TMP")
# shellcheck disable=SC2317,SC2329 # through _bounded
_create() { umask 0037; qemu-img create -q -f qcow2 -o "cluster_size=131072,extended_l2=on,preallocation=$PRE" "$TMP" "$SIZE" 2>&1; }
_bounded "${DOC[WAIT]}" _create
[ "$RC" != 124 ] || _fail "qemu-img create did not end within ${DOC[WAIT]} s"
[ "$RC" = 0 ] || _fail "qemu-img create ended with exit $RC: $(_safe "${OUT%%$'\n'*}")"
chmod 0640 -- "$TMP" || _fail "the mode of the new image could not be set"
# the human answer: the child node of the file below carries no virtual size line of its own
_bounded 20 qemu-img info -U -- "$TMP"
[ "$RC" = 0 ] || _fail "qemu-img cannot read the new image back"
VS=$(printf '%s' "$OUT" | sed -n 's/^virtual size: .*(\([0-9]\{1,20\}\) bytes)$/\1/p' | head -n 1)
CS=$(printf '%s' "$OUT" | sed -n 's/^cluster_size: \([0-9]\{1,12\}\)$/\1/p' | head -n 1)
L2=$(printf '%s' "$OUT" | sed -n 's/^ *extended l2: \([a-z]\{4,5\}\)$/\1/p' | head -n 1)
if [ "$CS" != 131072 ] || [ "$L2" != true ] || [ "$VS" != "$SIZE" ]; then
  _fail "layout_differs the new image reads back with cluster size ${CS:-?}, subclusters ${L2:-?}, ${VS:-?} bytes"
fi
if ! ln -- "$TMP" "$DST"; then
  [ ! -e "$DST" ] || _refuse "exists $FILE was made meanwhile"
  _fail "$FILE could not be linked into place"
fi
MADE+=("$DST")
rm -f -- "$TMP"
INO=$(stat -c '%i' -- "$DST") || _fail "$FILE cannot be read back"
printf 'made %s %s %s\n' "$FILE" "$VS" "$INO"
MADE=()
MADE_DIR=0
_end ok 0
'''

# MK Dec 2026 - the hookscript of the VM start guard on VMs of this node. The snippet first, through
# the node's own guard, which keeps it on this node in the storage pegaprox-snippets; then each
# VM whose hookscript is still what PegaProx read: none (-) or the copy node bundle 15 kept on a
# datastore (<storeid>)
_VMGUARD = r'''_key() {
  case $1 in
    VMS) echo 'list:1:64:^[1-9][0-9]{0,8}=(-|[A-Za-z][A-Za-z0-9_.-]{0,62}[A-Za-z0-9])$' ;;
    *) return 1 ;;
  esac
}
_doc
_need VMS
GUARD=$ROOT/usr/lib/pegaprox/ocfs2-vmlock
[[ -f $GUARD && -x $GUARD ]] || _refuse "no_guard the node scripts of this node have no VM start guard yet: update them first"
# node bundle 15 would put the snippet onto the datastores
V=$(sed -n '1,3s/^# PegaProx OCFS2 node bundle \([0-9]\{1,6\}\)$/\1/p' -- "$GUARD" 2>/dev/null | head -n 1)
if ! [[ $V =~ ^[0-9]+$ ]] || [ "$V" -lt 16 ]; then
  _refuse "no_guard the node scripts of this node (node bundle ${V:-?}) keep the snippet on the datastores: update them first"
fi
_bounded 30 "$GUARD" snippet
SNIP=$ROOT/var/lib/pegaprox-ocfs2/hookscripts/snippets/pegaprox-ocfs2-vmlock.sh
if [ "$RC" != 0 ] || [ ! -f "$SNIP" ] || [ -L "$SNIP" ] || [ ! -x "$SNIP" ] ||
    ! cmp -s -- "$ROOT/usr/lib/pegaprox/pegaprox-ocfs2-vmlock.sh" "$SNIP"; then
  _refuse "no_snippet the hookscript snippet could not be put in place: $(_safe "${OUT%%$'\n'*}")"
fi
HS=pegaprox-snippets:snippets/pegaprox-ocfs2-vmlock.sh
# the storage of that name has to lead to this very file: one somewhere else is not PegaProx's
_bounded 30 pvesm path "$HS"
P=${OUT%%$'\n'*}
if [ "$RC" != 0 ] || [ "$ROOT$P" != "$SNIP" ]; then
  _refuse "storage_differs $HS is $(_safe "${P:-not there}") on this node, not the snippet of the guard"
fi
printf 'snippet ok\n'
# the hookscript line of the config as it runs, above the first snapshot or pending section
_hs() { sed -n -e '/^\[/q' -e 's/^hookscript: *//p' -- "$1" 2>/dev/null | head -n 1; }
IFS=, read -r -a PAIRS <<< "${DOC[VMS]}"
declare -A SEEN=()
for pr in "${PAIRS[@]}"; do
  v=${pr%%=*}; was=${pr#*=}
  [ -z "${SEEN[$v]+x}" ] || _refuse "bad_name VM $v is named twice"
  SEEN[$v]=1
done
for pr in "${PAIRS[@]}"; do
  v=${pr%%=*}; was=${pr#*=}
  CONF=$ROOT/etc/pve/local/qemu-server/$v.conf
  if [[ ! -f $CONF || -L $CONF ]]; then printf 'vm %s gone\n' "$v"; continue; fi
  cur=$(_hs "$CONF")
  if [ "$cur" = "$HS" ]; then printf 'vm %s already\n' "$v"; continue; fi
  want=
  [ "$was" = - ] || want="$was:snippets/pegaprox-ocfs2-vmlock.sh"
  if [ "$cur" != "$want" ]; then printf 'vm %s other %s\n' "$v" "$(_safe "${cur:-none}")"; continue; fi
  SUM=$(sha1sum < "$CONF") || SUM=
  SUM=${SUM%% *}
  if ! [[ $SUM =~ ^[0-9a-f]{40}$ ]]; then printf 'vm %s failed %s\n' "$v" 'the digest of its config cannot be read'; continue; fi
  _bounded 60 qm set "$v" --hookscript "$HS" --digest "$SUM"
  if [ "$RC" != 0 ]; then
    printf 'vm %s failed %s\n' "$v" "$(_safe "qm set ended with exit $RC: ${OUT%%$'\n'*}")"
    continue
  fi
  cur=$(_hs "$CONF")
  if [ "$cur" = "$HS" ]; then printf 'vm %s set\n' "$v"; else printf 'vm %s failed %s\n' "$v" 'it reads back otherwise'; fi
done
_end ok 0
'''

_KERNEL = r'''_key() {
  case $1 in
    ACTION) echo '^(list|read|pin|unpin)$' ;;
    RUNNING|NEXT|EXPECT) echo "$RX_KVER" ;;
    BEFORE) echo "^(-|${RX_KVER:1:${#RX_KVER}-2})$" ;;
    ONCE) echo '^1$' ;;
    *) return 1 ;;
  esac
}
_doc
_need ACTION
ACTION=${DOC[ACTION]}
PIN=$ROOT/etc/kernel/proxmox-boot-pin
NEXTPIN=$ROOT/etc/kernel/next-boot-pin
UUIDS=$ROOT/etc/kernel/proxmox-boot-uuids
GRUBPIN=$ROOT/etc/default/grub.d/proxmox-kernel-pin.cfg
command -v proxmox-boot-tool >/dev/null 2>&1 || _fail "proxmox-boot-tool is not on this node"
# the first line of a pin file, '-' without one; a line that is no release reads as '?'
_pinned() {
  local x=
  if [ ! -e "$1" ]; then printf -- '-'; return; fi
  IFS= read -r x < "$1" 2>/dev/null || true
  if [[ $x =~ $RX_KVER ]]; then printf '%s' "$x"; else printf '?'; fi
}
ESP=0
[ ! -e "$UUIDS" ] || ESP=1
# what proxmox-boot-tool lists as installed, one release a line; a cut or failed list stops
LISTED=()
_list() {
  local l
  LISTED=()
  _bounded 60 proxmox-boot-tool kernel list
  [ "$RC" = 0 ] && [ "$CUT" = 0 ] || return 1
  while IFS= read -r l; do
    l=${l//[[:space:]]/}
    [[ $l =~ $RX_KVER ]] || continue
    case " ${LISTED[*]} " in *" $l "*) ;; *) LISTED+=("$l") ;; esac
  done <<< "$OUT"
}
_listed() { case " ${LISTED[*]} " in *" $1 "*) return 0 ;; esac; return 1; }
# the release the GRUB pin file names for its default entry, '-' without the file
_grubpin() {
  local l k=-
  [ -e "$GRUBPIN" ] || { printf -- '-'; return; }
  while IFS= read -r l; do
    case $l in GRUB_DEFAULT=*) ;; *) continue ;; esac
    if [[ $l =~ gnulinux-([0-9]+\.[0-9]+\.[0-9]+-[0-9]+-pve)-advanced ]]; then k=${BASH_REMATCH[1]}; else k='?'; fi
  done < "$GRUBPIN"
  printf '%s' "$k"
}
_refresh() {
  [ "$ESP" = 1 ] || return 0
  _bounded 300 proxmox-boot-tool refresh
  [ "$RC" = 0 ] || { printf '%s' "$OUT" | _log; return 1; }
}
_state() {
  local r
  r=$(uname -r 2>/dev/null || true)
  [[ $r =~ $RX_KVER ]] || r='?'
  printf 'running %s\n' "$r"
  printf 'pin %s\n' "$(_pinned "$PIN")"
  printf 'nextpin %s\n' "$(_pinned "$NEXTPIN")"
  printf 'grubpin %s\n' "$(_grubpin)"
  printf 'esp %s\n' "$ESP"
}
# the permanent pin back as it was ('-': none), and a one-time pin gone unless $2 is 0
_back() {
  local ok=0 once=${2:-1}
  if [ "$once" = 1 ] && [ -e "$NEXTPIN" ]; then
    _bounded 120 proxmox-boot-tool kernel unpin --next-boot
    [ "$RC" = 0 ] || ok=1
  fi
  if [ "$1" = - ]; then
    if [ -e "$PIN" ]; then
      _bounded 120 proxmox-boot-tool kernel unpin
      [ "$RC" = 0 ] || ok=1
    fi
  else
    _bounded 120 proxmox-boot-tool kernel pin "$1"
    [ "$RC" = 0 ] || ok=1
  fi
  _refresh || ok=1
  if [ "$(_pinned "$PIN")" != "$1" ]; then ok=1; fi
  if [ "$once" = 1 ] && [ -e "$NEXTPIN" ]; then ok=1; fi
  return "$ok"
}
case $ACTION in
  list)
    _list || _fail "proxmox-boot-tool kernel list did not answer whole (exit $RC)"
    _state
    for k in "${LISTED[@]}"; do printf 'kernel %s\n' "$k"; done
    printf 'done\n' ;;
  read)
    _state
    printf 'done\n' ;;
  pin)
    _need RUNNING
    RUNNING=${DOC[RUNNING]}; NEXT=${DOC[NEXT]:-}
    [ "$(uname -r 2>/dev/null)" = "$RUNNING" ] || _refuse "this node does not run $RUNNING"
    _list || _fail "proxmox-boot-tool kernel list did not answer whole (exit $RC)"
    _listed "$RUNNING" || _refuse "proxmox-boot-tool does not list $RUNNING"
    [ -z "$NEXT" ] || _listed "$NEXT" || _refuse "proxmox-boot-tool does not list $NEXT"
    [ ! -e "$NEXTPIN" ] || _refuse "a one-time pin is set already ($(_pinned "$NEXTPIN"))"
    BEFORE=$(_pinned "$PIN")
    [ "$BEFORE" != '?' ] || _refuse "the pin file names no kernel release"
    # the caller's pin as it read it: one set since is not PegaProx's to replace
    if [ -n "${DOC[BEFORE]+x}" ] && [ "$BEFORE" != "${DOC[BEFORE]}" ]; then
      _refuse "the pin is $BEFORE now, not ${DOC[BEFORE]} as read before"
    fi
    printf 'before %s\n' "$BEFORE"
    # the permanent pin first: a node that reboots after this boots the running kernel, never
    # the newest one; the one-time pin of the candidate only on top of it
    WHY=
    _bounded 120 proxmox-boot-tool kernel pin "$RUNNING"
    if [ "$RC" != 0 ] || [ "$(_pinned "$PIN")" != "$RUNNING" ]; then
      printf '%s' "$OUT" | _log
      WHY="the pin of $RUNNING did not take (exit $RC)"
    fi
    printf 'pinned %s\n' "$(_pinned "$PIN")"
    if [ -z "$WHY" ] && [ -n "$NEXT" ] && [ "$NEXT" != "$RUNNING" ]; then
      _bounded 120 proxmox-boot-tool kernel pin "$NEXT" --next-boot
      if [ "$RC" != 0 ] || [ "$(_pinned "$NEXTPIN")" != "$NEXT" ]; then
        printf '%s' "$OUT" | _log
        WHY="the one-time pin of $NEXT did not take (exit $RC)"
      fi
    fi
    [ -n "$WHY" ] || _refresh || WHY="proxmox-boot-tool refresh ended with exit $RC"
    WANT=$RUNNING
    [ -z "$NEXT" ] || WANT=$NEXT
    # read back what boots next: the pin files, and on plain GRUB the entry the pin file sets
    if [ -z "$WHY" ]; then
      G=$(_grubpin)
      if [ "$ESP" = 0 ] && [ "$G" != "$WANT" ]; then WHY="GRUB's default names ${G}, not $WANT"; fi
    fi
    printf 'nextboot %s\n' "$(_pinned "$NEXTPIN")"
    printf 'esp %s\n' "$ESP"
    if [ -n "$WHY" ]; then
      if _back "$BEFORE"; then printf 'undone %s\n' "$BEFORE"; else printf 'undone failed\n'; fi
      _fail "$WHY"
    fi
    printf 'boots %s\n' "$WANT"
    printf 'done\n' ;;
  unpin)
    _need BEFORE
    BEFORE=${DOC[BEFORE]}
    NOW=$(_pinned "$PIN")
    # only the pin PegaProx set goes: one the admin put in its place meanwhile stays
    if [ -n "${DOC[EXPECT]+x}" ] && [ "$NOW" != "${DOC[EXPECT]}" ] && [ "$NOW" != "$BEFORE" ]; then
      _refuse "the pin is $NOW now, not the one PegaProx set (${DOC[EXPECT]})"
    fi
    [ "$BEFORE" = - ] || { _list && _listed "$BEFORE"; } || _refuse "proxmox-boot-tool does not list $BEFORE"
    # a one-time pin goes only where the caller set it (ONCE)
    ONCE=${DOC[ONCE]:-0}
    _back "$BEFORE" "$ONCE" || _fail "the pin did not go back to $BEFORE (it is $(_pinned "$PIN"), one-time $(_pinned "$NEXTPIN"))"
    printf 'pin %s\n' "$(_pinned "$PIN")"
    printf 'done\n' ;;
esac
_end ok 0
'''

_KQ = r'''_key() {
  case $1 in
    ACTION) echo '^(write|verify|pingpong|reflink|punch|kmsg|modules|clean)$' ;;
    STOREID) echo "$RX_STOREID" ;;
    JOB) echo '^[0-9a-f]{16}$' ;;
    NAME) echo '^[a-z][a-z0-9-]{0,62}(\.clone)?$' ;;
    SUM) echo '^[0-9a-f]{64}$' ;;
    SIDE) echo '^[ab]$' ;;
    TURN) echo '^([1-9]|[1-5][0-9]|6[0-4])$' ;;
    COUNT) echo '^([1-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-6])$' ;;
    *) return 1 ;;
  esac
}
# shellcheck disable=SC2317,SC2329 # through _bounded
_kerrors() {
  local -a st
  dmesg 2>/dev/null | grep -a -e ERROR | grep -a -E -e 'o2hb|o2net|o2cb|o2dlm|dlm_|dlm:|ocfs2|OCFS2'
  st=("${PIPESTATUS[@]}")
  # grep finds nothing on a clean boot; dmesg itself has to answer
  [ "${st[0]}" = 0 ] && [ "${st[1]}" -le 1 ] && [ "${st[2]}" -le 1 ]
}
_doc
_need ACTION
ACTION=${DOC[ACTION]}
if [ "$ACTION" = modules ]; then
  for m in ocfs2 ocfs2_stack_o2cb ocfs2_stackglue ocfs2_nodemanager ocfs2_dlm ocfs2_dlmfs; do
    if [ -d "$ROOT/sys/module/$m" ]; then printf 'module %s 1\n' "$m"; else printf 'module %s 0\n' "$m"; fi
  done
  _end ok 0
fi
if [ "$ACTION" = kmsg ]; then
  # ERROR lines of the cluster stack since this boot; the ring buffer is all a boot keeps.
  # The job rebooted the node into the kernel it checks, so every line is that kernel's, its
  # join at boot too. Only those lines pass the pipe: the whole log is past 64 KiB seconds
  # after boot. A log that cannot be read whole tells nothing about the kernel
  _bounded 30 _kerrors
  if [ "$RC" != 0 ]; then printf 'unread dmesg ended with exit %s\n' "$RC"; _end ok 0; fi
  if [ "$CUT" != 0 ]; then printf 'unread its ERROR lines of the cluster stack pass 64 KiB\n'; _end ok 0; fi
  n=0
  o=0
  while IFS= read -r l; do
    case $l in *ERROR*) ;; *) continue ;; esac
    [[ $l =~ (o2hb|o2net|o2cb|o2dlm|dlm_|dlm:|ocfs2|OCFS2) ]] || continue
    # a refused orphan and its status line are a note, no error
    k=0
    _orphan "$l" || k=$?
    case $k in 0) o=$((o + 1)); continue ;; 2) continue ;; esac
    n=$((n + 1))
    [ "$n" -gt 5 ] || printf 'line %s\n' "$(_safe "$l")"
  done <<< "$OUT"
  printf 'errors %s\n' "$n"
  printf 'orphans %s\n' "$o"
  _end ok 0
fi
_need STOREID JOB
ID=${DOC[STOREID]}
case $ID in domain|bundle) _refuse "$ID is no datastore id" ;; esac
MP=/mnt/pve/$ID
_mounted "$MP" || _fail "$MP is no OCFS2 mount on this node"
# everything a check writes lives here and goes with the clean action
TOP=$ROOT$MP/.pegaprox
DIR=$TOP/kq-${DOC[JOB]}
if [ -L "$TOP" ] || [ -L "$DIR" ]; then _fail "the scratch directory is a symbolic link"; fi
if [ "$ACTION" = clean ]; then
  if [ -e "$DIR" ]; then
    _bounded 120 rm -rf --one-file-system -- "$DIR"
    if [ "$RC" != 0 ] || [ -e "$DIR" ]; then _fail "the scratch directory could not be removed (exit $RC)"; fi
  fi
  rmdir -- "$TOP" 2>/dev/null || true
  printf 'cleaned\n'
  _end ok 0
fi
if ! mkdir -p -- "$DIR" || ! chmod 0700 -- "$DIR"; then _fail "the scratch directory could not be made"; fi
F=
if [ -n "${DOC[NAME]+x}" ]; then F=$DIR/${DOC[NAME]}; fi
_sum() {
  local s
  _bounded 120 sha256sum -- "$1"
  [ "$RC" = 0 ] || return 1
  s=${OUT%% *}
  [[ $s =~ ^[0-9a-f]{64}$ ]] || return 1
  printf '%s' "$s"
}
case $ACTION in
  write)
    _need NAME
    [ ! -e "$F" ] || _fail "${DOC[NAME]} is there already"
    _bounded 120 dd if=/dev/urandom of="$F" bs=1M count=8 iflag=fullblock oflag=direct conv=fsync status=none
    [ "$RC" = 0 ] || _fail "the write ended with exit $RC"
    S=$(_sum "$F") || _fail "the checksum could not be read"
    printf 'sum %s\n' "$S" ;;
  verify)
    _need NAME SUM
    [ -f "$F" ] || _fail "${DOC[NAME]} is not there on this node"
    S=$(_sum "$F") || _fail "the checksum could not be read"
    if [ "$S" = "${DOC[SUM]}" ]; then printf 'match 1\n'; else printf 'match 0\n'; fi ;;
  reflink)
    _need NAME
    if [ ! -f "$F" ] || [ -e "$F.clone" ]; then _fail "${DOC[NAME]} is not there, or its clone is"; fi
    _bounded 60 cp --reflink=always -- "$F" "$F.clone"
    [ "$RC" = 0 ] || _fail "cp --reflink=always ended with exit $RC"
    printf 'cloned\n' ;;
  punch)
    _need NAME
    [ ! -e "$F" ] || _fail "${DOC[NAME]} is there already"
    _bounded 60 fallocate -l 64M -- "$F"
    [ "$RC" = 0 ] || _fail "fallocate ended with exit $RC"
    A=$(stat -c '%b %s' -- "$F") || _fail "the file could not be read"
    _bounded 60 fallocate --punch-hole --keep-size --offset 1048576 --length 16777216 -- "$F"
    [ "$RC" = 0 ] || _fail "fallocate --punch-hole ended with exit $RC"
    B=$(stat -c '%b %s' -- "$F") || _fail "the file could not be read"
    [[ "$A $B" =~ ^[0-9]+\ [0-9]+\ [0-9]+\ [0-9]+$ ]] || _fail "the size of the file reads oddly"
    printf 'punched %s %s\n' "$A" "$B" ;;
  pingpong)
    _need SIDE TURN COUNT
    P=$DIR/pingpong
    mkdir -p -- "$P" || _fail "the shared directory could not be made"
    i=0
    while [ "$i" -lt "${DOC[COUNT]}" ]; do
      i=$((i + 1))
      x=$P/${DOC[SIDE]}-${DOC[TURN]}-$i
      if ! { : > "$x.new" && mv -f -- "$x.new" "$x"; }; then _fail "create and rename $i of turn ${DOC[TURN]} failed"; fi
    done
    n=0
    for x in "$P"/*; do
      case $x in *.new) _fail "a rename was left half way: ${x##*/}" ;; esac
      [ -e "$x" ] && n=$((n + 1))
    done
    printf 'seen %s\n' "$n" ;;
esac
_end ok 0
'''

_USES = {
    'mkfs': ('rx_wwid', 'rx_cluster', 'dm', 'sb'),
    'superblock': ('rx_wwid', 'dm', 'sb'),
    'region': ('rx_wwid', 'rx_cluster', 'dm', 'sb'),
    'units': ('rx_storeid', 'sc', 'state'),
    'mount': ('rx_wwid', 'rx_storeid', 'sc', 'dm', 'mounted'),
    'probe': ('rx_storeid', 'mounted'),
    'verify': ('rx_cluster',),
    'apt': ('rx_pkg',),
    'member': ('rx_cluster', 'dm', 'sb'),
    'slotwatch': ('rx_cluster', 'dm'),
    'san-setup': ('rx_wwid', 'dm', 'state'),
    'reach': (),
    'grow': ('rx_wwid', 'rx_storeid', 'dm', 'dlmfs', 'orphan'),
    'clone': ('rx_storeid', 'mounted'),
    'locks': ('rx_wwid', 'rx_storeid', 'dm'),
    'fsck': ('rx_wwid', 'rx_storeid', 'sc', 'dm', 'dlmfs', 'state'),
    'slots': ('rx_wwid', 'rx_cluster', 'rx_storeid', 'dm', 'sb', 'dlmfs'),
    'subdisk': ('rx_wwid', 'rx_storeid', 'dm', 'mounted'),
    'kernel': ('rx_kver',),
    'kq': ('rx_storeid', 'mounted', 'orphan'),
    'vmguard': (),
}

_BODIES = {'mkfs': _MKFS, 'superblock': _SUPERBLOCK, 'region': _REGION, 'units': _UNITS, 'mount': _MOUNT,
           'probe': _PROBE, 'verify': _VERIFY, 'apt': _APT, 'member': _MEMBER, 'slotwatch': _SLOTWATCH,
           'san-setup': _SAN_SETUP, 'reach': _REACH, 'grow': _GROW, 'clone': _CLONE, 'locks': _LOCKS,
           'fsck': _FSCK, 'slots': _SLOTS, 'subdisk': _SUBDISK, 'kernel': _KERNEL, 'kq': _KQ, 'vmguard': _VMGUARD}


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


# LUNs or regions one region call takes: an online after each batch keeps a call well inside
# a step's deadline
REGION_CALL_MAX = 8


def region_add(cluster, wwids, *, online, mode_global=False):
    """o2cb add-heartbeat for each of `wwids` (LUNs formatted for `cluster` with a global
    heartbeat) in this order; with online the running cluster takes them in at once, every
    other region it runs stays, and each new one has to start. mode_global also sets the
    heartbeat mode, for a cluster.conf that has no region yet (domain create)."""
    cluster = _checked(F.check_name, cluster)
    ws = [_checked(F.check_wwid, w) for w in wwids or ()]
    if not 1 <= len(ws) <= REGION_CALL_MAX or len(set(ws)) != len(ws):
        _err(f'1 to {REGION_CALL_MAX} region LUNs, each once')
    n = len(ws)
    # per LUN its superblock (20 s) and add-heartbeat (60 s); online: the device scan, the
    # online itself and up to 20 s for the regions to start
    timeout = 30 + 80 * n + (60 if mode_global else 0) + ((60 + 60 + 20 * n + 25) if online else 0)
    if timeout > STEP_MAX:
        _err('that region call would take longer than a step may')
    pairs = [('CLUSTER', cluster), ('ACTION', 'add'), ('WWIDS', ','.join(ws)), ('ONLINE', 1 if online else 0)]
    if mode_global:
        pairs.append(('MODE_GLOBAL', 1))
    return _call('region', pairs, timeout, {'cluster': cluster, 'action': 'add', 'wwids': ws, 'uuids': [],
                                            'online': bool(online), 'mode_global': bool(mode_global)})


def region_remove(cluster, uuids, *, online=True):
    """o2cb remove-heartbeat of each region in `uuids`; with online the running cluster lets
    them go. A region o2cb holds (pinned) refuses the call before anything changes, and one
    the kernel keeps after the online goes back into cluster.conf by its UUID."""
    cluster = _checked(F.check_name, cluster)
    us = [_checked(F.check_region, u) for u in uuids or ()]
    if not 1 <= len(us) <= REGION_CALL_MAX or len(set(us)) != len(us):
        _err(f'1 to {REGION_CALL_MAX} regions, each once')
    n = len(us)
    # remove-heartbeat (60 s) per region; online: the device scan, the online, the wait, and
    # add-heartbeat (60 s) for each region the kernel may have kept
    timeout = 30 + 60 * n + ((60 + 60 + 20 * n + 25 + 60 * n) if online else 0)
    if timeout > STEP_MAX:
        _err('that region call would take longer than a step may')
    return _call('region', [('CLUSTER', cluster), ('ACTION', 'remove'), ('UUIDS', ','.join(us)),
                            ('ONLINE', 1 if online else 0)], timeout,
                 {'cluster': cluster, 'action': 'remove', 'wwids': [], 'uuids': us, 'online': bool(online),
                  'mode_global': False})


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
    if verb == 'trigger' and unit != 'pegaprox-ocfs2-retry.service':
        _err('only the retry run is triggered')
    return a


def _budget(a):
    if a == 'o2cb-stop':
        return O2CB_STOP_BUDGET
    if a in ('o2cb-start', 'san-start'):
        # a stop first when o2cb was taken offline by hand, then the start
        return O2CB_STOP_BUDGET + 310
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
    (refused while any OCFS2 is mounted; a runtime drop-in in /run lifts RefuseManualStop for
    the stop and goes again whatever the stop did, the one in /etc stays where it is),
    'o2cb-start' (starts o2cb.service; one that is active with no cluster online, as o2cb.init
    offline by hand leaves it, is stopped first: a start alone does nothing for it),
    'o2cb-dropin-restore' (drops what a stop that broke off left in /run and reloads; puts back
    a drop-in an older PegaProx held aside), 'o2cb-dropin-discard' (the domain leaves the node
    for good: neither copy in /run comes back), 'leave-hold'
    (writes MAINT_MARKER with the time: the node left its domain), 'leave-release' (removes
    it), 'ha-maint-release' (lifts the HA maintenance the gate asked for, when HA_MARKER says
    it did), 'state-discard' (removes STATE_FILES, the apt run's two only once it ended),
    'san-start' (the SAN unit runs the files there are now: restarted where systemd still holds
    it active and o2cb is stopped, started where it is not active, left where o2cb runs on it;
    o2cb active with no cluster online is stopped first, as for 'o2cb-start'), or
    '<verb>:<unit>' / (verb, unit) with verb in UNIT_VERBS and unit in UNITS or
    pegaprox-ocfs2@<storeid>.service. A stop or restart of the SAN unit is refused on the node
    while o2cb runs. 'trigger' is for pegaprox-ocfs2-retry.service only: its run is queued as its
    timer queues it, and not waited for."""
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


def barrier(storeid, on):
    """The write barriers of a mounted datastore switched by a remount, as its fstab line has
    them already; a node where it is not mounted answers so, and its next mount takes the line."""
    sid = _checked(F.check_storeid, storeid)
    if not isinstance(on, bool):
        _err('write barriers are on or off')
    return _call('mount', [('ACTION', 'barrier'), ('STOREID', sid), ('BARRIER', 1 if on else 0)], 120,
                 {'action': 'barrier', 'storeid': sid, 'barrier': on})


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


MEMBER_MODES = ('register', 'online')
MEMBER_TIMEOUT = 200
REACH_PORT_WAIT = 5


def _region_pairs(regions):
    out = []
    for r in regions or ():
        if not isinstance(r, (tuple, list)) or len(r) != 2:
            _err('a region is (wwid, uuid)')
        out.append(f'{_checked(F.check_wwid, r[0])}@{_checked(F.check_region, r[1])}')
    if not 1 <= len(out) <= S.REGIONS_MAX or len(set(out)) != len(out):
        _err(f'1 to {S.REGIONS_MAX} regions, each once')
    return out


def _node_rows(nodes):
    rows = []
    for n in nodes or ():
        if not isinstance(n, dict):
            _err('a node is {node, number, ip}')
        num = n.get('number')
        if type(num) is not int or not 0 <= num <= S.NUMBER_MAX:
            _err(f'an o2cb node number is 0 to {S.NUMBER_MAX}')
        rows.append((num, _checked(F.check_node, n.get('node')), _checked(F.check_ipv4, n.get('ip'))))
    if not rows or any(len({r[i] for r in rows}) != len(rows) for i in range(3)):
        _err('a node set has nodes, each with a number, name and address of its own')
    return sorted(rows)


def member(cluster, *, mode, conf_sha, o2cb_sha, before_sha, after_sha, threshold, regions, nodes, gone=None):
    """The node set `nodes` ([{'node', 'number', 'ip'}]) on a running member whose cluster.conf
    already is the one of that set (conf_sha): register-cluster (mode 'register') or o2cb.init
    online ('online'), done only while configfs hashes to before_sha, judged by after_sha
    afterwards. regions [(wwid, uuid)] must all run there; gone, an o2cb number the member must
    no longer see heartbeat or connected."""
    cluster = _checked(F.check_name, cluster)
    if mode not in MEMBER_MODES:
        _err(f'mode is one of {", ".join(MEMBER_MODES)}')
    shas = {k: _checked(F.check_sha256, v, k) for k, v in (('conf_sha', conf_sha), ('o2cb_sha', o2cb_sha),
                                                          ('before_sha', before_sha), ('after_sha', after_sha))}
    if shas['before_sha'] == shas['after_sha']:
        _err('the node set before and after are the same')
    threshold = _checked(F.check_threshold, threshold)
    regs = _region_pairs(regions)
    rows = _node_rows(nodes)
    pairs = [('CLUSTER', cluster), ('MODE', mode), ('CONF_SHA256', shas['conf_sha']),
             ('O2CB_SHA256', shas['o2cb_sha']), ('BEFORE_SHA256', shas['before_sha']),
             ('AFTER_SHA256', shas['after_sha']), ('THRESHOLD', threshold), ('REGIONS', ','.join(regs)),
             ('NODES', ','.join(f'{a}:{b}:{c}' for a, b, c in rows))]
    if gone is not None:
        if type(gone) is not int or not 0 <= gone <= S.NUMBER_MAX or gone in {r[0] for r in rows}:
            _err('gone is an o2cb number outside the node set')
        pairs.append(('GONE', gone))
    return _call('member', pairs, MEMBER_TIMEOUT,
                 {'cluster': cluster, 'mode': mode, 'regions': [r.split('@')[1] for r in regs],
                  'after': shas['after_sha'], 'before': shas['before_sha'], 'gone': gone})


def slotwatch(cluster, number, *, regions=(), samples=3, every=5, disk=False):
    """Whether the o2cb number `number` heartbeats or is connected anywhere the node sees it,
    `samples` looks `every` seconds apart; with disk, also its slot on each region LUN."""
    cluster = _checked(F.check_name, cluster)
    if type(number) is not int or not 0 <= number <= S.NUMBER_MAX:
        _err(f'an o2cb node number is 0 to {S.NUMBER_MAX}')
    if type(samples) is not int or not 2 <= samples <= 5 or type(every) is not int or not 2 <= every <= 10:
        _err('2 to 5 looks, 2 to 10 seconds apart')
    pairs = [('CLUSTER', cluster), ('NUMBER', number), ('SAMPLES', samples), ('EVERY', every),
             ('DISK', 1 if disk else 0)]
    regs = []
    if disk:
        regs = _region_pairs(regions)
        pairs.append(('REGIONS', ','.join(regs)))
    timeout = 30 + samples * every + (samples * len(regs) * 12 if disk else 0)
    if timeout > STEP_MAX:
        _err('that many looks at that many regions take longer than a step may')
    return _call('slotwatch', pairs, timeout, {'cluster': cluster, 'number': number, 'samples': samples,
                                                'regions': [r.split('@')[1] for r in regs], 'disk': bool(disk)})


def san_setup(action, *, targets=(), rt=None, wwids=(), paths=None, pve_multipath=False, fc_rescan=False):
    """iSCSI and multipath of a joining node: 'read' tells the initiator, the FC ports, the
    records and sessions of `targets` (iqn@portal), whether each of `wwids` is on the
    multipath list, its map and paths, and the multipath configuration's hashes; 'apply'
    makes the missing records (default interface, startup manual, replacement timeout rt[t]),
    logs them in, multipath -a for the WWIDs unless Proxmox VE manages multipath, an FC
    rescan with fc_rescan, and waits until each map has paths[w] active paths."""
    if action not in ('read', 'apply'):
        _err("action is 'read' or 'apply'")
    tgts = list(targets or ())
    if len(tgts) > S.TARGETS_MAX or len(set(tgts)) != len(tgts) or not all(S.valid_target(t) for t in tgts):
        _err(f'at most {S.TARGETS_MAX} iSCSI targets as iqn@portal, each once')
    ws = [_checked(F.check_wwid, w) for w in wwids or ()]
    if not 1 <= len(ws) <= 128 or len(set(ws)) != len(ws):
        _err('1 to 128 WWIDs, each once')
    paths = dict(paths or {})
    if set(paths) != set(ws) or not all(type(paths[w]) is int and 1 <= paths[w] <= 8 for w in ws):
        _err('a path count of 1 to 8 for each WWID')
    pairs = [('ACTION', action)]
    if tgts:
        pairs.append(('TARGETS', ','.join(tgts)))
    if action == 'apply' and tgts:
        rt = dict(rt or {})
        if set(rt) != set(tgts) or not all(type(rt[t]) is int and 0 <= rt[t] <= 999 for t in tgts):
            _err('a replacement timeout of 0 to 999 s for each target')
        # '#' and not '=': the document splits each line at its first '='
        pairs.append(('RT', ','.join(f'{t}#{rt[t]}' for t in tgts)))
    pairs += [('WWIDS', ','.join(ws)), ('PATHS', ','.join(f'{w}#{paths[w]}' for w in ws)),
              ('PVE_MP', 1 if pve_multipath else 0), ('FC', 1 if fc_rescan else 0)]
    if action == 'read':
        timeout = 60 + 35 * len(tgts) + 5 * len(ws)
    else:
        timeout = 60 + 45 * len(tgts) + 40 * len(ws) + 150
    return _call('san-setup', pairs, min(timeout, STEP_MAX),
                 {'action': action, 'targets': tgts, 'wwids': ws, 'paths': paths})


def reach(addrs, wait=45):
    """A TCP connect to port 7777 of each of `addrs`, failures tried again for `wait` seconds."""
    ips = [_checked(F.check_ipv4, a) for a in addrs or ()]
    if not 1 <= len(ips) <= 254 or len(set(ips)) != len(ips):
        _err('1 to 254 addresses, each once')
    if type(wait) is not int or not 0 <= wait <= 999:
        _err('wait is 0 to 999 seconds')
    # the last pass may start right before the wait runs out and try every address once more
    timeout = wait + REACH_PORT_WAIT * len(ips) + 32
    if timeout > STEP_MAX:
        _err('that many addresses take longer than a step may')
    return _call('reach', [('ADDRS', ','.join(ips)), ('WAIT', wait)], timeout, {'addrs': ips})


def users(storeid):
    """Who holds the mount of a datastore, read only: 'inuse' with the processes fuser names,
    'idle', or 'unmounted already'. Nothing is unmounted or killed."""
    sid = _checked(F.check_storeid, storeid)
    return _call('mount', [('ACTION', 'users'), ('STOREID', sid)], 60, {'action': 'users', 'storeid': sid})


# the facts of a grow step cost one multipathd listing, debugfs, df and dmesg, each bounded
GROW_FACTS = 90
GROW_RESIZE = 60
BLOCKS_MAX = 10 ** 14 - 1
_UUID_RX = re.compile(r'[0-9A-F]{32}')


def _grow(action, wwid, storeid, uuid, extra, timeout, values=None):
    wwid, sid = _checked(F.check_wwid, wwid), _checked(F.check_storeid, storeid)
    if not isinstance(uuid, str) or not _UUID_RX.fullmatch(uuid):
        _err('a filesystem UUID is 32 hex digits in upper case')
    pairs = [('ACTION', action), ('WWID', wwid), ('STOREID', sid), ('UUID', uuid)] + list(extra)
    return _call('grow', pairs, min(timeout, STEP_MAX),
                 dict(values or {}, action=action, wwid=wwid, storeid=sid, uuid=uuid))


def grow_measure(wwid, storeid, uuid, since=None):
    """What a node sees of a datastore's LUN, read only: the map by its WWID (whatever
    multipathd calls it), every path with its state and size, the mount, the volume in
    debugfs and a recovery, df, a running tunefs.ocfs2, the kernel lines since `since` (the
    node's clock) that a grow must not leave behind (a refused orphan and its status line are
    counted apart, in kmsg_orphans: they are no error of the device; None when more came since
    then than the step reads), the running kernel."""
    extra = []
    if since is not None:
        if type(since) is not int or not 0 <= since < 10 ** 12:
            _err('since is a time of the node, in seconds')
        extra.append(('SINCE', since))
    return _grow('measure', wwid, storeid, uuid, extra, GROW_FACTS)


def grow_rescan(wwid, storeid, uuid, paths):
    """Each SCSI path of the map reads its size again (sysfs rescan, 30 s each), then the
    facts. Refused for a map with a path that is no sd device."""
    if type(paths) is not int or not 1 <= paths <= 64:
        _err('a map has 1 to 64 paths')
    return _grow('rescan', wwid, storeid, uuid, (), 30 + 35 * paths + GROW_FACTS)


def grow_resize(wwid, storeid, uuid):
    """multipathd resize map, refused unless every path is active and ready, there are two
    or more, they agree on the size and it is larger than the map."""
    return _grow('resize', wwid, storeid, uuid, (), GROW_RESIZE + 30 + GROW_FACTS)


def grow_tunefs(wwid, storeid, uuid, blocks, timeout):
    """tunefs.ocfs2 -S to exactly `blocks` (of 4 KiB), with the checks of the map, its paths,
    the mount and the volume once more in the same script right before."""
    if type(blocks) is not int or not 1 <= blocks <= BLOCKS_MAX:
        _err('blocks is a whole number of 4 KiB blocks')
    if type(timeout) is not int or not 1 <= timeout <= STEP_MAX - GROW_FACTS - 60:
        _err('the deadline of tunefs.ocfs2 does not fit into one step')
    return _grow('tunefs', wwid, storeid, uuid, [('BLOCKS', blocks), ('TIMEOUT', timeout)],
                 timeout + 60 + GROW_FACTS, {'blocks': blocks, 'timeout': timeout})


CLONE_FILE_RE = re.compile(r'(vm|base)-([0-9]{1,9})-disk-([0-9]{1,3})\.(qcow2|raw)')
CLONE_NEW_RE = re.compile(r'vm-([0-9]{1,9})-disk-([0-9]{1,3})\.(qcow2|raw)')
CLONE_PAIRS_MAX = 16
_SHA1 = re.compile(r'[0-9a-f]{40}')


def clone_copy(vmid, newid, storeid, uuid, conf_sha1, new_node, new_sha1, pairs, tag):
    """Reflink the images `pairs` [(source file, new file)] of the stopped VM `vmid` on
    `storeid` into images/<newid>/, on the node that holds the VM's config, under the VM's
    config lock and only while its config still has the sha1 `conf_sha1` and the empty VM
    `newid` on `new_node` still has `new_sha1`. uuid: the datastore's filesystem, whose
    refcount feature the step checks. tag names the step's temporary files."""
    for v in (vmid, newid):
        if type(v) is not int or not 1 <= v <= 999999999:
            _err('a VM id is a whole number from 1 to 999999999')
    if vmid == newid:
        _err('the clone needs an id of its own')
    sid = _checked(F.check_storeid, storeid)
    u = str(uuid or '').replace('-', '').upper()
    if not re.fullmatch(r'[0-9A-F]{32}', u):
        _err('uuid: the filesystem UUID of the datastore')
    if not all(isinstance(x, str) and _SHA1.fullmatch(x) for x in (conf_sha1, new_sha1)):
        _err('the configs are pinned by their sha1')
    if not isinstance(new_node, str) or not S.NODE_RE.fullmatch(new_node):
        _err('new_node: the node the new VM was made on')
    if not isinstance(tag, str) or not re.fullmatch(r'[0-9a-f]{16}', tag):
        _err('tag: 16 hex digits')
    pairs = list(pairs or ())
    if not 1 <= len(pairs) <= CLONE_PAIRS_MAX:
        _err(f'1 to {CLONE_PAIRS_MAX} images')
    files = []
    for pair in pairs:
        src, dst = pair if isinstance(pair, (tuple, list)) and len(pair) == 2 else (None, None)
        ms = CLONE_FILE_RE.fullmatch(src) if isinstance(src, str) else None
        md = CLONE_NEW_RE.fullmatch(dst) if isinstance(dst, str) else None
        if not ms or not md or int(ms.group(2)) != vmid or int(md.group(1)) != newid or ms.group(4) != md.group(3):
            _err(f'{pair!r} is no pair of an image of VM {vmid} and one of VM {newid}')
        files.append(dst)
    if len(set(files)) != len(files):
        _err('an image of the new VM is named twice')
    # per image qemu-img 20 s and cp 60 s, a reflink takes milliseconds; the lock waits 60 s
    timeout = min(STEP_MAX, 60 + 30 + 10 + 90 * len(pairs))
    return _call('clone', [('VMID', vmid), ('NEWID', newid), ('STOREID', sid), ('UUID', u),
                           ('CONF_SHA1', conf_sha1), ('NEW_NODE', new_node), ('NEW_SHA1', new_sha1),
                           ('FILES', ','.join(f'{a}/{b}' for a, b in pairs)), ('TAG', tag)], timeout,
                 {'vmid': vmid, 'newid': newid, 'storeid': sid, 'files': files})


_LOCK_NAME = re.compile(r'[A-Z][0-9A-Fa-f]{6,40}')
_VOLUME = re.compile(r'[0-9A-F]{32}')


def locks(action, storeid, wwid, uuid, names=()):
    """The live lock read of the datastore `storeid` (its LUN `wwid`, its volume `uuid`):
    'waiters' reads the LOCK_WAITERS_EXPLAIN oldest waiters on the node with the path of each
    inode and the master and queues of each lock; 'owners' the queues of `names` (up to 8) on
    the node that masters them."""
    if action not in LOCK_ACTIONS:
        _err(f'{action!r} is no lock read')
    sid, wwid = _checked(F.check_storeid, storeid), _checked(F.check_wwid, wwid)
    if not isinstance(uuid, str) or not _VOLUME.fullmatch(uuid):
        _err('a volume UUID is 32 hex digits in upper case')
    names = list(names or ())
    if action == 'waiters' and names:
        _err('the waiters are read without names')
    if action == 'owners' and not (1 <= len(names) <= LOCK_WAITERS_EXPLAIN and len(set(names)) == len(names)
                                   and all(isinstance(n, str) and _LOCK_NAME.fullmatch(n) for n in names)):
        _err(f'1 to {LOCK_WAITERS_EXPLAIN} lock names, each once')
    pairs = [('ACTION', action), ('STOREID', sid), ('WWID', wwid), ('UUID', uuid)]
    if names:
        pairs.append(('NAMES', ','.join(names)))
    # 4 s per debugfs.ocfs2 call: a path and the queues of each waiter, or the queues of each name
    return _call('locks', pairs, 90 if action == 'waiters' else 60,
                 {'action': action, 'storeid': sid, 'wwid': wwid, 'uuid': uuid, 'names': names})


_OFFLINE_ID = re.compile(r'[0-9a-f]{16}')


def _oid(offline_id):
    if not isinstance(offline_id, str) or not _OFFLINE_ID.fullmatch(offline_id):
        _err('the id of an offline hold is 16 hex digits')
    return offline_id


def fsck(action, storeid, *, wwid=None, uuid=None, slotmap=False, offline_id=None):
    """The offline work of a datastore on one node: 'free' (wwid and uuid of its volume;
    slotmap also asks the slot map on the LUN, on the node that runs the check), 'start' (the
    fsck unit of the hold offline_id, on the node it names) or 'status' (the unit, the result,
    the log; offline_id tells the parser which result is this hold's; own_errors the lines of
    P.FSCK_OWN_ERROR in the whole log, None where it could not be read or there is none, and
    own_lines the first P.FSCK_OWN_NAMED of them)."""
    sid = _checked(F.check_storeid, storeid)
    if action == 'free':
        w, u = _checked(F.check_wwid, wwid), _checked(F.check_region, uuid)
        return _call('fsck', [('ACTION', 'free'), ('STOREID', sid), ('WWID', w), ('UUID', u),
                              ('SLOTMAP', 1 if slotmap else 0)], 90,
                     {'action': 'free', 'storeid': sid, 'wwid': w, 'uuid': u, 'slotmap': bool(slotmap)})
    if action == 'start':
        oid = _oid(offline_id)
        return _call('fsck', [('ACTION', 'start'), ('STOREID', sid), ('OFFLINE_ID', oid)], 120,
                     {'action': 'start', 'storeid': sid, 'offline_id': oid})
    if action == 'status':
        oid = _oid(offline_id)
        return _call('fsck', [('ACTION', 'status'), ('STOREID', sid)], 45,
                     {'action': 'status', 'storeid': sid, 'offline_id': oid})
    _err(f'{action!r} is no action of the fsck step')


def slots_set(storeid, wwid, uuid, cluster, slots):
    """tunefs.ocfs2 -N <slots> on the volume of a datastore no node has mounted."""
    sid, w = _checked(F.check_storeid, storeid), _checked(F.check_wwid, wwid)
    u, cluster = _checked(F.check_region, uuid), _checked(F.check_name, cluster)
    if type(slots) is not int or not 2 <= slots <= S.SLOTS_MAX:
        _err(f'node slots are 2 to {S.SLOTS_MAX}')
    # two reads of the slot map and the superblock, tunefs itself, the count read back
    return _call('slots', [('ACTION', 'set'), ('STOREID', sid), ('WWID', w), ('UUID', u), ('CLUSTER', cluster),
                           ('SLOTS', slots)], 450,
                 {'storeid': sid, 'wwid': w, 'uuid': u, 'cluster': cluster, 'slots': slots})


SUBDISK_FILE_RE = re.compile(r'vm-([1-9][0-9]{0,8})-disk-([0-9]{1,3})\.qcow2')
SUBDISK_SIZE_MAX = 64 * 1024 ** 4
# full writes every byte while PegaProx waits; past this PVE allocates the disk in its own task
SUBDISK_FULL_MAX = 64 * 1024 ** 3
SUBDISK_WAIT = 60
_TAG = re.compile(r'[0-9a-f]{16}')


def subdisk(storeid, wwid, vmid, file, size_bytes, preallocation, tag):
    """Make the qcow2 image `file` of VM `vmid` on the datastore `storeid` (its LUN `wwid`),
    `size_bytes` large, with 128 KiB clusters and subclusters and the preallocation given; it
    is refused when the file is there. tag names the temporary file."""
    sid, w = _checked(F.check_storeid, storeid), _checked(F.check_wwid, wwid)
    if type(vmid) is not int or not 1 <= vmid <= 999999999:
        _err('a VM id is a whole number from 1 to 999999999')
    m = SUBDISK_FILE_RE.fullmatch(file) if isinstance(file, str) else None
    if not m or int(m.group(1)) != vmid:
        _err(f'{file!r} is no qcow2 image name of VM {vmid}')
    if type(size_bytes) is not int or not 0 < size_bytes <= SUBDISK_SIZE_MAX or size_bytes % 512:
        _err('the size is a whole number of 512-byte sectors, up to 64 TiB')
    if preallocation not in S.PREALLOC_MODES:
        _err(f"preallocation is one of {', '.join(S.PREALLOC_MODES)}")
    if preallocation == 'full' and size_bytes > SUBDISK_FULL_MAX:
        _err('an image this large with preallocation full takes longer than this step waits')
    if not isinstance(tag, str) or not _TAG.fullmatch(tag):
        _err('tag: 16 hex digits')
    # full writes zeros: about 1.4 s per GiB measured, twice that allowed
    wait = SUBDISK_WAIT if preallocation != 'full' else 30 + 2 * -(-size_bytes // 1024 ** 3)
    return _call('subdisk', [('STOREID', sid), ('WWID', w), ('VMID', vmid), ('FILE', file), ('SIZE', size_bytes),
                             ('PREALLOC', preallocation), ('WAIT', wait), ('TAG', tag)], wait + 20 + 30,
                 {'storeid': sid, 'wwid': w, 'vmid': vmid, 'file': file, 'size': size_bytes,
                  'preallocation': preallocation})


VMGUARD_MAX = 64
VMGUARD_WAIT = 60


def vmguard(vms):
    """The hookscript of the VM start guard (ocfs2_files.HOOKSCRIPT, the snippet on the node) for
    the VMs of this node `vms` {vmid: the hookscript PegaProx read: None for none, or the storeid
    of the datastore whose copy of node bundle 15 it names}. A VM whose hookscript is no longer
    that is left as it is and answered 'other'."""
    if not isinstance(vms, dict) or not 1 <= len(vms) <= VMGUARD_MAX:
        _err(f'1 to {VMGUARD_MAX} VMs at a time')
    pairs = []
    for vmid, was in sorted(vms.items()):
        if type(vmid) is not int or not 1 <= vmid <= 999999999:
            _err('a VM id is a whole number from 1 to 999999999')
        if was is not None:
            was = _checked(F.check_storeid, was)
            if was == F.SNIPPET_STORAGE:
                _err(f'VM {vmid} has the hookscript of {F.SNIPPET_STORAGE} already')
        pairs.append(f"{vmid}={was or '-'}")
    # the snippet and pvesm path, then each qm set with its read back
    timeout = 60 + len(pairs) * (VMGUARD_WAIT + 5) + 20
    return _call('vmguard', [('VMS', ','.join(pairs))], min(timeout, STEP_MAX), {'vms': dict(vms)})


# a Proxmox VE kernel as uname -r prints it, the same rule the node scripts read it with
KVER_RE = re.compile(r'[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}-[0-9]{1,6}-pve')
# pin: the list, the two pins, a refresh where an ESP list exists, and the way back the same
KERNEL_PIN_BUDGET = 60 + 120 + 120 + 300 + 120 + 120 + 300 + 30
KQ_ACTIONS = ('write', 'verify', 'pingpong', 'reflink', 'punch', 'kmsg', 'modules', 'clean')
KQ_NAME_RE = re.compile(r'[a-z][a-z0-9-]{0,62}(?:\.clone)?')
_SHA_RE = re.compile(r'[0-9a-f]{64}')


def _kver(value, what):
    if not isinstance(value, str) or not KVER_RE.fullmatch(value):
        _err(f'{what}: a kernel release as uname -r prints it')
    return value


def kernel_list():
    """What the node runs and boots next (the pins, the GRUB pin file, an ESP list) and every
    kernel proxmox-boot-tool lists."""
    return _call('kernel', [('ACTION', 'list')], 100, {'action': 'list'})


def kernel_read():
    """What the node runs and the pins it has, without the kernel list."""
    return _call('kernel', [('ACTION', 'read')], 40, {'action': 'read'})


def kernel_pin(running, nxt=None, before=None):
    """Pin `running` (it must be what the node runs) for good, then `nxt` for the next boot
    only; refresh where an ESP list exists, and read back that the next boot is `nxt` (or
    `running`). Anything off puts the pins back as they were and fails. With `before` (the
    pin the caller read, '-' for none) the step refuses when the node is pinned otherwise now."""
    running = _kver(running, 'running')
    pairs, values = [('ACTION', 'pin'), ('RUNNING', running)], {'action': 'pin', 'running': running, 'next': None}
    if nxt is not None and nxt != running:
        values['next'] = _kver(nxt, 'next')
        pairs.append(('NEXT', values['next']))
    if before is not None:
        pairs.append(('BEFORE', before if before == '-' else _kver(before, 'before')))
    return _call('kernel', pairs, KERNEL_PIN_BUDGET, values)


def kernel_unpin(before, expect=None, once=False):
    """The permanent pin back to `before` ('-' for none). With `expect` the step refuses when
    the node is pinned to anything but that or `before`: a pin the admin set meanwhile stays.
    A one-time pin goes only with `once`, for a caller that set one itself; else it stays."""
    if before != '-':
        before = _kver(before, 'before')
    pairs, values = [('ACTION', 'unpin'), ('BEFORE', before)], {'action': 'unpin', 'before': before}
    if expect is not None:
        pairs.append(('EXPECT', _kver(expect, 'expect')))
        values['expect'] = expect
    if once:
        pairs.append(('ONCE', '1'))
    return _call('kernel', pairs, 60 + 120 + 120 + 300 + 30, values)


def kq(action, storeid=None, job=None, name=None, sha=None, side=None, turn=None, count=None):
    """One part of a kernel check on a datastore, in <mountpoint>/.pegaprox/kq-<job>/: write
    (8 MiB of random data to `name`, its sha256), verify (`name` against `sha`), reflink
    (`name` to `name`.clone with cp --reflink=always), punch (fallocate 64 MiB, punch 16 MiB),
    pingpong (`count` creates and renames of `side` in turn `turn` in one shared directory, and
    how many the directory holds), clean (the directory gone); kmsg reads the ERROR lines of
    the cluster stack since boot (a refused orphan and its status line count as orphans, not as
    errors; `errors` stays None and `unread` says why when dmesg did not answer or those lines
    pass 64 KiB), modules which of P.BOOT_MODULES are loaded; neither needs a datastore."""
    if action not in KQ_ACTIONS:
        _err(f'{action!r} is no part of a kernel check')
    pairs, values = [('ACTION', action)], {'action': action}
    if action in ('kmsg', 'modules'):
        return _call('kq', pairs, 60, values)
    sid = _checked(F.check_storeid, storeid)
    if not isinstance(job, str) or not S.JOB_ID_RE.fullmatch(job):
        _err('job: a job id')
    pairs += [('STOREID', sid), ('JOB', job)]
    values.update(storeid=sid, job=job)
    if action in ('write', 'verify', 'reflink', 'punch'):
        if not isinstance(name, str) or not KQ_NAME_RE.fullmatch(name):
            _err('name: a scratch file name')
        pairs.append(('NAME', name))
        values['name'] = name
    if action == 'verify':
        if not isinstance(sha, str) or not _SHA_RE.fullmatch(sha):
            _err('sha: a sha256 in hex')
        pairs.append(('SUM', sha))
        values['sha'] = sha
    if action == 'pingpong':
        if side not in ('a', 'b') or type(turn) is not int or not 1 <= turn <= 64 or \
                type(count) is not int or not 1 <= count <= 256:
            _err('side a or b, a turn of 1 to 64, a count of 1 to 256')
        pairs += [('SIDE', side), ('TURN', turn), ('COUNT', count)]
        values.update(side=side, turn=turn, count=count)
    timeout = {'write': 160, 'verify': 160, 'reflink': 90, 'punch': 150, 'pingpong': 120, 'clean': 150}[action]
    return _call('kq', pairs, timeout, values)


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
_KV = r'[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}-[0-9]{1,6}-pve'
_LINES = {
    'mkfs': {
        'dev': re.compile(r'^dev (dm-[0-9]{1,6}) ([0-9]{1,19})$'),
        'hit': re.compile(rf'^hit (holder|partition|mounted|swap|lvm-pv|signature|head|tail|region)( {_SAFE}{{0,300}})?$'),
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
        'region': re.compile(rf'^region (?:({_W}) ({_U}) (added|present)|({_U}) (removed|absent|kept))$'),
        'pinned': re.compile(rf'^pinned ({_U})$'),
        'online': re.compile(r'^online (done|skipped|offline)$'),
        'lost': re.compile(rf'^lost ({_U})$'),
        'cfg': re.compile(rf'^cfg ({_U}) ([A-Za-z0-9._-]{{1,32}}|-) ([0-9]{{1,10}}|-)$'),
        'confregion': re.compile(rf'^confregion ({_U})$'),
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
        'inuse': re.compile(rf'^inuse ({_SID})$'),
        'idle': re.compile(rf'^idle ({_SID})$'),
        'barrier': re.compile(rf'^barrier ({_SID}) ([01])( already)?$'),
        'remounting': re.compile(rf'^remounting ({_SID})$'),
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
    'member': {
        'state': re.compile(r'^state after$'),
        'region': re.compile(rf'^region ({_U}) (dm-[0-9]{{1,6}}) running$'),
        'gone': re.compile(r'^gone ([0-9]{1,3}) absent$'),
        'pre': re.compile(r'^pre regions ([0-9]{1,2}) quorum ([0-9]{1,2}|-)$'),
        'apply': re.compile(r'^apply rc ([0-9]{1,3})$'),
        'configfs': re.compile(rf'^configfs ({_SHA})$'),
        'post': re.compile(r'^post regions ([0-9]{1,2}) quorum ([0-9]{1,2}|-)$'),
        'lost': re.compile(rf'^lost ({_U})$'),
    },
    'slotwatch': {
        'live': re.compile(rf'^live ([1-5]) (0|1|unknown) (-|{_U}(?: {_U}){{0,31}})$'),
        'net': re.compile(r'^net ([1-5]) (0|1|unknown)$'),
        'slot': re.compile(rf'^slot ([1-5]) ({_U}) (?:([0-9a-fA-F]{{1,16}}) ([0-9a-fA-F]{{1,16}})|(empty|unread|unsupported))$'),
    },
    'san-setup': {
        'initiator': re.compile(r'^initiator (-|iqn\.[0-9]{4}-[0-9]{2}\.[A-Za-z0-9.-]+(?::[A-Za-z0-9.:_-]{1,200})?)$'),
        'fcport': re.compile(r'^fcport (host[0-9]{1,5}) (0x[0-9a-fA-F]{16})$'),
        'record': re.compile(r'^record (\S{1,300}) (present|absent) auth (none|chap|unknown) startup ([a-z]{1,16}|-) '
                             r'rt ([0-9]{1,6}|-)$'),
        'session': re.compile(r'^session (\S{1,300}) ([0-9]{1,4}|-)$'),
        'wwid': re.compile(rf'^wwid ({_W}) (listed|absent)$'),
        'map': re.compile(rf'^map ({_W}) (dm-[0-9]{{1,6}}|-) ([0-9]{{1,3}}) ([0-9]{{1,3}}) ([0-9]{{1,19}})$'),
        'mpconf': re.compile(rf'^mpconf ({_SHA}|absent)$'),
        'mpconfd': re.compile(rf'^mpconfd ([A-Za-z0-9._-]{{1,64}}) ({_SHA})$'),
        'added': re.compile(r'^added (record|wwid) (\S{1,300})$'),
        'login': re.compile(r'^login (\S{1,300}) (ok|failed ([0-9]{1,3}))$'),
        'rescan': re.compile(r'^rescan (host[0-9]{1,5})$'),
    },
    'reach': {
        'reach': re.compile(r'^reach ([0-9]{1,3}(?:\.[0-9]{1,3}){3}) (ok|timeout|refused)$'),
    },
    'grow': {
        'clock': re.compile(r'^clock ([0-9]{1,12})$'),
        'map': re.compile(rf'^map ({_W}) (dm-[0-9]{{1,6}}) ([0-9]{{1,19}})$'),
        'path': re.compile(r'^path ([A-Za-z0-9._-]{1,32}) ([a-z][a-z/_-]{0,19}) ([a-z][a-z/_-]{0,19}) ([0-9]{1,19})$'),
        'mount': re.compile(r'^mount (?:(rw|ro) ([0-9]{1,5}:[0-9]{1,8})|(none) -)$'),
        'fs': re.compile(rf'^fs ({_U}|-)$'),
        'recovery': re.compile(r'^recovery (none|unknown|[0-9]{1,3}(?: [0-9]{1,3}){0,63})$'),
        'df': re.compile(r'^df (?:([0-9]{1,19}) ([0-9]{1,19})|unknown)$'),
        'tunefsproc': re.compile(r'^tunefsproc (running|none|unknown)$'),
        'kmsg': re.compile(r'^kmsg ([0-9]{1,9}|unknown)$'),
        'kmsgorphan': re.compile(r'^kmsgorphan ([0-9]{1,9})$'),
        'kmsgline': re.compile(rf'^kmsgline ({_SAFE}{{1,300}})$'),
        'kernel': re.compile(rf'^kernel ({_SAFE}{{1,64}})$'),
        'rescanned': re.compile(r'^rescanned (sd[a-z]{1,4}) ([0-9]{1,19})$'),
        'resized': re.compile(r'^resized ([0-9]{1,19})$'),
        'tunefs': re.compile(r'^tunefs (start|timeout|rc ([0-9]{1,3}))$'),
        'clusters': re.compile(r'^clusters ([0-9]{1,12})$'),
        'dlmfs': re.compile(r'^dlmfs (none|removed|kept)$'),
    },
    'clone': {
        'cloned': re.compile(r'^cloned (vm-[0-9]{1,9}-disk-[0-9]{1,3}\.(?:qcow2|raw)) ([0-9]{1,20}) ([0-9]{1,20})$'),
    },
    'locks': {
        'stats': re.compile(r'^stats (0|1|-)$'),
        'count': re.compile(r'^count ([0-9]{1,12}) ([0-9]{1,12}) ([0-9]{1,12}) ([0-9]{1,12}) ([01])$'),
        'waiter': re.compile(r'^waiter ([A-Z][0-9A-Fa-f]{6,40}) (-1|[0-9]{1,20}) (-1|[0-5]) (-1|[0-5])$'),
        'path': re.compile(rf'^path ([A-Z][0-9A-Fa-f]{{6,40}}) (/{_SAFE}{{0,299}})$'),
        'nopath': re.compile(r'^nopath ([A-Z][0-9A-Fa-f]{6,40})$'),
        'owner': re.compile(r'^owner ([A-Z][0-9A-Fa-f]{6,40}) ([0-9]{1,3})$'),
        'queue': re.compile(r'^queue ([A-Z][0-9A-Fa-f]{6,40}) (Granted|Converting|Blocked) ([0-9]{1,3}) '
                            r'(NL|CR|CW|PR|PW|EX|IV)$'),
        'unread': re.compile(r'^unread ([A-Z][0-9A-Fa-f]{6,40})$'),
    },
    'fsck': {
        'free': re.compile(rf'^free ({_SID})$'),
        'started': re.compile(rf'^started ({_SID})$'),
        'unit': re.compile(r'^unit ([a-z-]{1,20})$'),
        'result': re.compile(rf'^result ([A-Z][A-Z0-9_]{{0,31}})=({_SAFE}{{0,{P.FSCK_REASON_MAX}}})$'),
        'noresult': re.compile(r'^noresult$'),
        'ownerrs': re.compile(r'^ownerrs ([0-9]{1,9}|-)$'),
        'ownerr': re.compile(rf'^ownerr ({_SAFE}{{1,{P.FSCK_OWN_LINE_MAX}}})$'),
    },
    'subdisk': {
        'made': re.compile(r'^made (vm-[0-9]{1,9}-disk-[0-9]{1,3}\.qcow2) ([0-9]{1,20}) ([0-9]{1,20})$'),
    },
    'kernel': {
        'running': re.compile(rf'^running ({_KV}|\?)$'),
        'pin': re.compile(rf'^pin ({_KV}|-|\?)$'),
        'nextpin': re.compile(rf'^nextpin ({_KV}|-|\?)$'),
        'grubpin': re.compile(rf'^grubpin ({_KV}|-|\?)$'),
        'esp': re.compile(r'^esp ([01])$'),
        'kernel': re.compile(rf'^kernel ({_KV})$'),
        'before': re.compile(rf'^before ({_KV}|-)$'),
        'pinned': re.compile(rf'^pinned ({_KV}|-|\?)$'),
        'nextboot': re.compile(rf'^nextboot ({_KV}|-|\?)$'),
        'boots': re.compile(rf'^boots ({_KV})$'),
        'undone': re.compile(rf'^undone ({_KV}|-|failed)$'),
        'done': re.compile(r'^(done)$'),
    },
    'kq': {
        'sum': re.compile(rf'^sum ({_SHA})$'),
        'match': re.compile(r'^match ([01])$'),
        'seen': re.compile(r'^seen ([0-9]{1,6})$'),
        'cloned': re.compile(r'^(cloned)$'),
        'punched': re.compile(r'^punched ([0-9]{1,20}) ([0-9]{1,20}) ([0-9]{1,20}) ([0-9]{1,20})$'),
        'errors': re.compile(r'^errors ([0-9]{1,9})$'),
        'orphans': re.compile(r'^orphans ([0-9]{1,9})$'),
        'unread': re.compile(rf'^unread ({_SAFE}{{1,120}})$'),
        'line': re.compile(rf'^line ({_SAFE}{{0,300}})$'),
        'cleaned': re.compile(r'^(cleaned)$'),
        'module': re.compile(r'^module ([a-z0-9_]{1,32}) ([01])$'),
    },
    'vmguard': {
        'snippet': re.compile(r'^snippet (ok)$'),
        'vm': re.compile(rf'^vm ([1-9][0-9]{{0,8}}) (set|already|gone|other|failed)( {_SAFE}{{1,300}})?$'),
    },
    'slots': {
        'before': re.compile(r'^before ([0-9]{1,3})$'),
        'tunefs': re.compile(r'^tunefs (start|rc ([0-9]{1,3}))$'),
        'slots': re.compile(r'^slots ([0-9]{1,3})$'),
        'unknown': re.compile(r'^unknown slots$'),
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
        # MK Dec 2026 - this text reaches job logs and API answers: a key or a token the node's
        # stderr carried goes first, as everywhere else node text is shown
        said = nodejobs.short(nodejobs.scrub(err), 200)
        return None, None, None, f'the step did not start (exit code {rc})' + (f': {said}' if said else '')
    body = lines[starts[-1] + 1:]
    while body and not body[-1].strip():
        body.pop()
    m = re.match(rf'^~~end pp-ocfs2-step {re.escape(step)} (ok|refused|failed)$', body[-1]) if body else None
    if not m:
        # what it did end with, so a cut answer can be told from a step that stopped
        tail = nodejobs.short(body[-1], 80) if body else 'nothing after its start'
        return None, None, None, f'the step did not come to its end (exit code {rc}, last line: {tail})'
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
    """regions [{'wwid', 'uuid', 'added'}] of an add, removed {uuid: removed|absent|kept} of a
    removal, pinned [uuid], online (done, skipped, offline), lost [uuid], cfg {uuid: {'dev',
    'pid'}}, running [uuid with both], confregions (cluster.conf order), mode, conf_sha256. A
    failed or refused answer keeps what it told: the undo needs to know what was added."""
    v = call.values
    res.update(regions=[], removed={}, pinned=[], online=None, lost=[], cfg={}, running=[], confregions=[],
               mode=None, conf_sha256=None)
    told = collections.Counter()
    for verb, m in got:
        key = (verb, m.group(1) or m.group(4)) if verb in ('region', 'pinned', 'lost', 'cfg', 'confregion') \
            else (verb,)
        told[key] += 1
        if told[key] > 1:
            raise _Odd(f'{verb} is there twice')
        if verb == 'region' and m.group(1):
            if v['action'] != 'add':
                raise _Odd('a removal answered with an added region')
            res['regions'].append({'wwid': m.group(1), 'uuid': m.group(2), 'added': m.group(3) == 'added'})
        elif verb == 'region':
            if v['action'] != 'remove':
                raise _Odd('an addition answered with a removed region')
            res['removed'][m.group(4)] = m.group(5)
        elif verb == 'pinned':
            res['pinned'].append(m.group(1))
        elif verb == 'online':
            res['online'] = m.group(1)
        elif verb == 'lost':
            res['lost'].append(m.group(1))
        elif verb == 'cfg':
            dev = None if m.group(2) == '-' else m.group(2)
            res['cfg'][m.group(1)] = {'dev': dev, 'pid': _opt(m.group(3))}
            if dev and m.group(3) != '-':
                res['running'].append(m.group(1))
        elif verb == 'confregion':
            if len(res['confregions']) >= S.REGIONS_MAX:
                raise _Odd('cluster.conf names more regions than o2cb takes')
            res['confregions'].append(m.group(1))
        elif verb == 'mode':
            res['mode'] = 'global'
        elif verb == 'conf':
            res['conf_sha256'] = m.group(1)
    if v['action'] == 'add':
        answered = [r['wwid'] for r in res['regions']] == v['wwids']
        started = res['online'] != 'done' or all(r['uuid'] in res['running'] for r in res['regions'])
        whole = answered and started and (res['mode'] == 'global') == v['mode_global']
    else:
        whole = list(res['removed']) == v['uuids'] and all(x in ('removed', 'absent') for x in res['removed'].values())
    online_ok = res['online'] in (('done', 'offline') if v['online'] else ('skipped',))
    res['_complete'] = whole and online_ok and not res['lost'] and not res['pinned'] and res['conf_sha256'] is not None
    res['_why'] = 'the region change did not come out whole'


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
    res.update(mounted=None, already=False, busy=False, users=[], in_use=None, barrier=None, remounting=False)
    sid = call.values['storeid']
    action = call.values['action']
    for v, m in got:
        if v in ('mounted', 'unmounted', 'busy', 'inuse', 'idle', 'barrier', 'remounting') and m.group(1) != sid:
            raise _Odd('the answer is for another datastore')
        if v == 'remounting':
            # a remount that may still run there; the step fails with it
            if action != 'barrier' or res['status'] == 'ok':
                raise _Odd('a remount that still runs is told only by a barrier action that failed')
            res['remounting'] = True
            continue
        if v == 'barrier':
            # a mount found in place tells how it runs as well
            if action not in ('barrier', 'mount') or res['barrier'] is not None or \
                    (action == 'mount' and not m.group(3)):
                raise _Odd('the barriers are told only once and only when asked')
            res['barrier'] = m.group(2) == '1'
            if action == 'barrier':
                res['mounted'], res['already'] = True, bool(m.group(3))
            continue
        if v in ('inuse', 'idle'):
            if call.values['action'] != 'users' or res['in_use'] is not None:
                raise _Odd('who holds the mount is told only once and only when asked')
            res['in_use'], res['mounted'] = v == 'inuse', True
            continue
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
    if action == 'users':
        res['_complete'] = (res['mounted'] is False and res['already']) or res['in_use'] is not None
        return
    if action == 'barrier':
        # not mounted is done as well: its next mount reads the fstab line
        res['_complete'] = (res['mounted'] is False and res['already']) or res['barrier'] is call.values['barrier']
        return
    if res['barrier'] is not None and not (res['mounted'] and res['already']):
        raise _Odd('the barriers of a mount are told only for one in place')
    want = action == 'mount'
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


# where each fact of the member step stands; a region and a lost region come once per region
_MEMBER_ORDER = {'state': 0, 'region': 1, 'gone': 2, 'pre': 3, 'apply': 4, 'configfs': 5, 'post': 6, 'lost': 7}


def _p_member(call, res, got):
    res.update(already=False, regions=[], gone=None, pre=None, apply_rc=None, configfs=None, post=None, lost=[])
    told = collections.Counter()
    last = -1
    for v, m in got:
        rank = _MEMBER_ORDER[v]
        if rank < last:
            raise _Odd(f'{v} comes out of its order')
        last = rank
        if v not in ('region', 'lost'):
            told[v] += 1
            if told[v] > 1:
                raise _Odd(f'{v} is there twice')
        if v == 'state':
            res['already'] = True
        elif v == 'region':
            res['regions'].append(m.group(1))
        elif v == 'gone':
            res['gone'] = int(m.group(1))
        elif v in ('pre', 'post'):
            res[v] = {'regions': int(m.group(1)), 'quorum': None if m.group(2) == '-' else int(m.group(2))}
        elif v == 'apply':
            res['apply_rc'] = int(m.group(1))
        elif v == 'configfs':
            res['configfs'] = m.group(1)
        elif v == 'lost':
            res['lost'].append(m.group(1))
    if len(set(res['regions'])) != len(res['regions']) or len(set(res['lost'])) != len(res['lost']):
        raise _Odd('a region is told twice')
    if res['already'] and (res['regions'] or res['pre'] or res['apply_rc'] is not None or res['lost']):
        raise _Odd('the node set is the new one and is changed all the same')
    if res['status'] != 'ok':
        return
    v = call.values
    if res['lost'] or res['configfs'] != v['after'] or res['post'] is None:
        raise _Odd('it ended ok without the new node set or with a region lost')
    if (res['gone'] is None) != (v['gone'] is None or res['already']) or \
            (res['gone'] is not None and res['gone'] != v['gone']):
        raise _Odd('the node that leaves is not the one asked about')
    res['_complete'] = res['already'] or (res['regions'] == v['regions'] and res['pre'] is not None
                                          and res['apply_rc'] is not None)
    res['_why'] = 'the answer lacks a region or the change itself'


def _slot_verdict(vals):
    if 'unsupported' in vals:
        return 'unsupported'
    if 'unread' in vals:
        return 'unread'
    if all(x == 'empty' for x in vals):
        return 'empty'
    # a slot that starts being written between two looks moves as well
    seqs = {x[0].lower() if isinstance(x, tuple) else None for x in vals}
    return 'active' if len(seqs) > 1 else 'quiet'


def _p_slotwatch(call, res, got):
    v = call.values
    n, regions = v['samples'], v['regions']
    res.update(samples=[], slots={}, live=False, net=False, unknown=False, verdict=None)
    want = []
    for i in range(1, n + 1):
        want += [('live', i), ('net', i)] + [('slot', i, u) for u in regions]
    seen = []
    looks = {i: {'live': None, 'where': [], 'net': None} for i in range(1, n + 1)}
    raw = {u: [] for u in regions}
    for verb, m in got:
        i = int(m.group(1))
        key = (verb, i) if verb != 'slot' else (verb, i, m.group(2))
        seen.append(key)
        if seen != want[:len(seen)]:
            raise _Odd(f'{verb} {i} is not the fact that comes next')
        if verb == 'live':
            looks[i]['live'] = None if m.group(2) == 'unknown' else m.group(2) == '1'
            looks[i]['where'] = [] if m.group(3) == '-' else m.group(3).split(' ')
        elif verb == 'net':
            looks[i]['net'] = None if m.group(2) == 'unknown' else m.group(2) == '1'
        else:
            raw[m.group(2)].append(m.group(5) or (m.group(3), m.group(4)))
    res['samples'] = [looks[i] for i in range(1, n + 1)]
    res['slots'] = {u: _slot_verdict(vals) for u, vals in raw.items() if vals}
    res['live'] = any(s['live'] for s in res['samples'])
    res['net'] = any(s['net'] for s in res['samples'])
    res['unknown'] = any(s['live'] is None or s['net'] is None for s in res['samples'][:len(seen)]) or \
        'unread' in res['slots'].values()
    if res['live'] or res['net']:
        res['verdict'] = 'live'
    elif 'active' in res['slots'].values():
        res['verdict'] = 'slot_active'
    elif res['unknown']:
        res['verdict'] = 'unknown'
    else:
        res['verdict'] = 'quiet'
    res['_complete'] = seen == want
    res['_why'] = 'not every look was answered for'


def _p_san(call, res, got):
    v = call.values
    targets, wwids, read = v['targets'], v['wwids'], v['action'] == 'read'
    res.update(initiator=None, fcports={}, records={}, sessions={}, listed={}, maps={}, mpconf=None, mpconfd={},
               added={'records': [], 'wwids': []}, logins={}, rescanned=[])
    told = collections.Counter()
    only = {'read': ('initiator', 'fcport', 'record', 'session', 'wwid', 'map', 'mpconf', 'mpconfd'),
            'apply': ('added', 'login', 'rescan', 'map')}[v['action']]
    for verb, m in got:
        if verb not in only:
            raise _Odd(f'{verb} is no fact of {v["action"]}')
        key = (verb,) if verb in ('initiator', 'mpconf') else (verb, m.group(1)) if verb != 'added' else \
            (verb, m.group(1), m.group(2))
        told[key] += 1
        if told[key] > 1:
            raise _Odd(f'{" ".join(key)} is there twice')
        if verb in ('record', 'session', 'login') and m.group(1) not in targets or \
                verb in ('wwid', 'map') and m.group(1) not in wwids:
            raise _Odd(f'{verb} names something it was not asked about')
        if verb == 'initiator':
            res['initiator'] = None if m.group(1) == '-' else m.group(1)
        elif verb == 'fcport':
            res['fcports'][m.group(1)] = m.group(2).lower()
        elif verb == 'record':
            res['records'][m.group(1)] = {'present': m.group(2) == 'present', 'auth': m.group(3),
                                          'startup': None if m.group(4) == '-' else m.group(4),
                                          'rt': None if m.group(5) == '-' else int(m.group(5))}
        elif verb == 'session':
            res['sessions'][m.group(1)] = None if m.group(2) == '-' else int(m.group(2))
        elif verb == 'wwid':
            res['listed'][m.group(1)] = m.group(2) == 'listed'
        elif verb == 'map':
            res['maps'][m.group(1)] = {'dm': None if m.group(2) == '-' else m.group(2), 'active': int(m.group(3)),
                                       'total': int(m.group(4)), 'size_bytes': int(m.group(5))}
        elif verb == 'mpconf':
            res['mpconf'] = None if m.group(1) == 'absent' else m.group(1)
        elif verb == 'mpconfd':
            res['mpconfd'][m.group(1)] = m.group(2)
        elif verb == 'added':
            kind, what = m.group(1), m.group(2)
            if what not in (targets if kind == 'record' else wwids):
                raise _Odd(f'added names a {kind} it was not asked about')
            res['added']['records' if kind == 'record' else 'wwids'].append(what)
        elif verb == 'login':
            res['logins'][m.group(1)] = 'ok' if m.group(2) == 'ok' else int(m.group(3))
        elif verb == 'rescan':
            res['rescanned'].append(m.group(1))
    if read:
        res['_complete'] = told[('initiator',)] == 1 and told[('mpconf',)] == 1 and \
            set(res['records']) == set(targets) == set(res['sessions']) and \
            set(res['listed']) == set(wwids) == set(res['maps'])
        res['_why'] = 'the answer lacks a target or a LUN'
        return
    short = [w for w, mp in res['maps'].items() if mp['active'] < v['paths'][w]]
    if res['status'] == 'ok' and short:
        raise _Odd('it ended ok with a LUN short of its paths')
    res['_complete'] = set(res['logins']) == set(targets) and set(res['maps']) == set(wwids)
    res['_why'] = 'the answer lacks a target or a LUN'


def _p_reach(call, res, got):
    res['reach'] = {}
    for _v, m in got:
        if m.group(1) not in call.values['addrs'] or m.group(1) in res['reach']:
            raise _Odd('an address is told twice or was not asked about')
        res['reach'][m.group(1)] = m.group(2)
    if res['status'] == 'ok' and any(x != 'ok' for x in res['reach'].values()):
        raise _Odd('it ended ok with an address it did not reach')
    res['_complete'] = list(res['reach']) == call.values['addrs']
    res['_why'] = 'not every address was answered for'


_GROW_FACTS = ('clock', 'map', 'mount', 'fs', 'recovery', 'df', 'tunefsproc', 'kmsg', 'kernel')


def _p_grow(call, res, got):
    res.update(clock=None, map=None, paths=[], mount=None, maj_min=None, fs=None, recovery=None, df=None,
               tunefs_running=None, kmsg=None, kmsg_orphans=0, kmsg_lines=[], kernel=None, rescanned={}, resized=None,
               tunefs={'started': False, 'rc': None, 'timeout': False}, clusters=None, dlmfs=None)
    action = call.values['action']
    told = collections.Counter()
    for v, m in got:
        if v == 'kmsgline':
            res['kmsg_lines'].append(m.group(1))
            continue
        if v in ('path', 'rescanned'):
            key = (v, m.group(1))
        elif v == 'tunefs':
            key = (v, 'start' if m.group(1) == 'start' else 'end')
        else:
            key = (v,)
        told[key] += 1
        if told[key] > 1:
            raise _Odd(f'{" ".join(key)} is there twice')
        if v == 'clock':
            res['clock'] = int(m.group(1))
        elif v == 'map':
            res['map'] = {'name': m.group(1), 'dm': m.group(2), 'bytes': int(m.group(3))}
        elif v == 'path':
            res['paths'].append({'dev': m.group(1), 'dm_state': m.group(2), 'checker': m.group(3),
                                 'bytes': int(m.group(4))})
        elif v == 'mount':
            res['mount'] = m.group(3) or m.group(1)
            res['maj_min'] = m.group(2)
        elif v == 'fs':
            res['fs'] = None if m.group(1) == '-' else m.group(1)
        elif v == 'recovery':
            res['recovery'] = None if m.group(1) == 'unknown' else ([] if m.group(1) == 'none' else _ints(m.group(1)))
        elif v == 'df':
            res['df'] = {'size': int(m.group(1)), 'used': int(m.group(2))} if m.group(1) else None
        elif v == 'tunefsproc':
            res['tunefs_running'] = {'running': True, 'none': False}.get(m.group(1))
        elif v == 'kmsg':
            res['kmsg'] = None if m.group(1) == 'unknown' else int(m.group(1))
        elif v == 'kmsgorphan':
            res['kmsg_orphans'] = int(m.group(1))
        elif v == 'kernel':
            res['kernel'] = m.group(1)
        elif v == 'rescanned':
            res['rescanned'][m.group(1)] = int(m.group(2))
        elif v == 'resized':
            res['resized'] = int(m.group(1))
        elif v == 'tunefs':
            if m.group(1) == 'start':
                res['tunefs']['started'] = True
            elif m.group(1) == 'timeout':
                res['tunefs']['timeout'] = True
            else:
                res['tunefs']['rc'] = int(m.group(2))
        elif v == 'clusters':
            res['clusters'] = int(m.group(1))
        elif v == 'dlmfs':
            res['dlmfs'] = m.group(1)
    if len(res['kmsg_lines']) > 5 or (res['kmsg_lines'] and not res['kmsg']):
        raise _Odd('more kernel lines than counted')
    if told[('kmsgorphan',)] and res['kmsg'] is None:
        raise _Odd('refused orphans counted in a kernel log that was not read')
    t = res['tunefs']
    if action != 'tunefs' and (t['started'] or told[('tunefs', 'end')] or res['clusters'] is not None
                               or res['dlmfs'] is not None):
        raise _Odd('a grow step that did not run tunefs.ocfs2 tells of it')
    if told[('tunefs', 'end')] and not t['started']:
        raise _Odd('tunefs.ocfs2 ended without a start')
    if (action != 'rescan' and res['rescanned']) or (action != 'resize' and res['resized'] is not None):
        raise _Odd('the answer is for another grow action')
    measured = all(told[(k,)] == 1 for k in _GROW_FACTS) and bool(res['paths'])
    done = {
        'measure': True,
        'rescan': bool(res['rescanned']) and set(res['rescanned']) == {p['dev'] for p in res['paths']},
        'resize': res['resized'] is not None,
        'tunefs': t['started'] and t['rc'] == 0 and res['clusters'] is not None,
    }[action]
    res['_complete'] = measured and done
    res['_why'] = 'the answer lacks a part of what the node sees of the LUN'


def _p_clone(call, res, got):
    res['cloned'] = []
    for _v, m in got:
        res['cloned'].append({'file': m.group(1), 'size': int(m.group(2)), 'inode': int(m.group(3))})
    names = [c['file'] for c in res['cloned']]
    if len(set(names)) != len(names) or not set(names) <= set(call.values['files']):
        raise _Odd('the images answered are not the ones sent')
    if res['status'] == 'ok' and names != call.values['files']:
        raise _Odd('it ended ok without every image')
    res['_complete'] = res['status'] == 'ok'


def _p_locks(call, res, got):
    res.update(stats=None, lockres=None, waiting=None, busy=None, odd=None, cut=None, waiters=[], paths={},
               owners={}, queues={}, unread=[])
    told, nopath = collections.Counter(), set()
    waiters = set()
    asked = set(call.values['names'])
    for v, m in got:
        if v in ('stats', 'count'):
            told[v] += 1
            if told[v] > 1:
                raise _Odd(f'{v} is there twice')
        name = m.group(1)
        if v == 'stats':
            res['stats'] = {'1': True, '0': False, '-': None}[name]
        elif v == 'count':
            res['lockres'], res['waiting'], res['busy'], res['odd'] = (int(m.group(i)) for i in (1, 2, 3, 4))
            res['cut'] = m.group(5) == '1'
        elif v == 'waiter':
            if name in waiters:
                raise _Odd('a waiter is there twice')
            waiters.add(name)
            res['waiters'].append({'name': name, 'age_us': None if m.group(2) == '-1' else int(m.group(2)),
                                   'level': int(m.group(3)), 'requested': int(m.group(4))})
        elif v in ('path', 'nopath'):
            if name not in waiters or name in res['paths'] or name in nopath:
                raise _Odd('a path of no waiter, or twice')
            if v == 'path':
                res['paths'][name] = m.group(2)
            else:
                nopath.add(name)
        elif v in ('owner', 'unread'):
            if name not in (waiters | asked) or name in res['owners'] or name in res['unread']:
                raise _Odd('a lock answered that was not asked, or twice')
            if v == 'owner':
                res['owners'][name] = int(m.group(2))
            else:
                res['unread'].append(name)
        elif v == 'queue':
            if name not in res['owners']:
                raise _Odd('a queue of a lock without its master')
            res['queues'].setdefault(name, []).append({'queue': m.group(2), 'node': int(m.group(3)),
                                                       'level': m.group(4)})
    answered = set(res['owners']) | set(res['unread'])
    if call.values['action'] == 'waiters':
        inodes = {n for n in waiters if n[0] in 'MWODTF' and len(n) >= 23}
        res['_complete'] = told['stats'] == 1 and told['count'] == 1 and answered == waiters \
            and set(res['paths']) | nopath == inodes
    else:
        if told or waiters:
            raise _Odd('the queues of named locks came with waiters')
        res['_complete'] = answered == asked
    res['_why'] = 'not every lock was answered for'


# the states of a unit that may still run fsck; one systemctl could not name counts as running
FSCK_RUNNING = ('active', 'activating', 'deactivating', 'reloading', 'unknown')


def _p_fsck(call, res, got):
    res.update(free=False, started=False, unit=None, result=None, ours=False, own_errors=None, own_lines=[],
               own_unread=False)
    action, sid = call.values['action'], call.values['storeid']
    told, result, empty = collections.Counter(), {}, False
    for v, m in got:
        if v in ('free', 'started') and m.group(1) != sid:
            raise _Odd('the answer is for another datastore')
        if v == 'ownerr':
            # the first P.FSCK_OWN_NAMED of the lines ownerrs counts
            res['own_lines'].append(m.group(1))
            if len(res['own_lines']) > P.FSCK_OWN_NAMED:
                raise _Odd('more errors of fsck.ocfs2 named than the status names')
            told[(v,)] = 1
            continue
        key = (v, m.group(1)) if v == 'result' else (v,)
        told[key] += 1
        if told[key] > 1:
            raise _Odd(f"{' '.join(key)} is there twice")
        if v == 'free':
            res['free'] = True
        elif v == 'started':
            res['started'] = True
        elif v == 'unit':
            res['unit'] = m.group(1)
        elif v == 'noresult':
            empty = True
        elif v == 'result':
            result[m.group(1)] = m.group(2)
        elif v == 'ownerrs':
            res['own_errors'] = None if m.group(1) == '-' else int(m.group(1))
            # the log is there and could not be read: no count, which is not 0
            res['own_unread'] = m.group(1) == '-'
    # each action prints its own lines and none of another's
    mine = {'free': {'free'}, 'start': {'started', 'unit'},
            'status': {'unit', 'result', 'noresult', 'ownerrs', 'ownerr'}}[action]
    if {k[0] for k in told} - mine:
        raise _Odd(f'the {action} answer carries lines of another action')
    if empty and result:
        raise _Odd('a result and none at once')
    if res['own_lines'] and not told[('ownerrs',)]:
        raise _Odd('errors of fsck.ocfs2 named without their count')
    if res['own_errors'] is not None and len(res['own_lines']) > res['own_errors']:
        raise _Odd('more errors of fsck.ocfs2 named than counted')
    if action == 'free':
        res['_complete'] = res['free']
    elif action == 'start':
        res['_complete'] = res['started'] and res['unit'] is not None
    else:
        res['result'] = result or None
        res['ours'] = bool(result) and result.get('OFFLINE_ID') == call.values['offline_id']
        res['_complete'] = res['unit'] is not None and (empty or bool(result))
    res['_why'] = f'the {action} answer lacks a part'


def _p_slots(call, res, got):
    res.update(before=None, started=False, tunefs_rc=None, slots=None)
    told = collections.Counter()
    for v, m in got:
        if v == 'tunefs':
            key = 'tunefs start' if m.group(1) == 'start' else 'tunefs rc'
        else:
            key = 'slots' if v == 'unknown' else v
        told[key] += 1
        if told[key] > 1:
            raise _Odd(f'{key} is there twice')
        if v == 'before':
            res['before'] = int(m.group(1))
        elif v == 'tunefs' and m.group(1) == 'start':
            res['started'] = True
        elif v == 'tunefs':
            res['tunefs_rc'] = int(m.group(2))
        elif v == 'slots':
            res['slots'] = int(m.group(1))
    # started is set before any of these raises: a tunefs that may have run is never "nothing ran"
    if res['status'] == 'refused' and res['started']:
        raise _Odd('tunefs ran in spite of a refusal')
    if told['tunefs rc'] and not res['started']:
        raise _Odd('an exit of a tunefs that never started')
    if res['status'] != 'ok':
        return
    want = call.values['slots']
    if res['before'] is None or not told['slots']:
        raise _Odd('it ended ok without the slot count before and after')
    if res['started']:
        res['_complete'] = res['tunefs_rc'] == 0 and res['slots'] == want
    else:
        res['_complete'] = res['before'] == want and res['slots'] == want
    res['_why'] = f'the volume does not read back with {want} node slots'


def _p_subdisk(call, res, got):
    res['made'] = None
    for _v, m in got:
        if res['made'] is not None:
            raise _Odd('the image is answered twice')
        res['made'] = {'file': m.group(1), 'size': int(m.group(2)), 'inode': int(m.group(3))}
    made = res['made']
    if made and (made['file'] != call.values['file'] or made['size'] != call.values['size']):
        raise _Odd('the image answered is not the one asked for')
    if made and res['status'] != 'ok':
        raise _Odd('it made the image and did not end ok')
    if res['status'] == 'ok' and not made:
        raise _Odd('it ended ok without the image')
    res['_complete'] = res['status'] == 'ok'


def _p_vmguard(call, res, got):
    """res['vms'] {vmid: (set|already|gone|other|failed, text)} and res['snippet'] (bool). Every
    VM asked about is answered once, after the snippet."""
    res['snippet'], res['vms'] = False, {}
    want = call.values['vms']
    for verb, m in got:
        if verb == 'snippet':
            if res['snippet'] or res['vms']:
                raise _Odd('the snippet line')
            res['snippet'] = True
            continue
        vmid = int(m.group(1))
        if not res['snippet'] or vmid not in want or vmid in res['vms']:
            raise _Odd('a VM line')
        text = (m.group(3) or '').strip()
        if bool(text) != (m.group(2) in ('other', 'failed')):
            raise _Odd('a VM line')
        res['vms'][vmid] = (m.group(2), text)
    if res['status'] == 'ok' and set(res['vms']) != set(want):
        raise _Odd('a VM is not answered')
    res['_complete'] = res['status'] == 'ok'


def _p_kernel(call, res, got):
    v = call.values
    one = {}
    res.update(running=None, pin=None, nextpin=None, grubpin=None, esp=None, kernels=[], before=None, pinned=None,
               nextboot=None, boots=None, undone=None)
    for verb, m in got:
        if verb == 'kernel':
            res['kernels'].append(m.group(1))
            continue
        if verb in one:
            raise _Odd(f'{verb} is answered twice')
        one[verb] = m.group(1)
    for k in ('running', 'pin', 'nextpin', 'grubpin', 'before', 'pinned', 'nextboot', 'boots', 'undone'):
        res[k] = one.get(k)
    res['esp'] = None if 'esp' not in one else one['esp'] == '1'
    if res['status'] != 'ok':
        return
    if 'done' not in one:
        raise _Odd('it ended ok without its last line')
    want = {'list': {'running', 'pin', 'nextpin', 'grubpin', 'esp'}, 'read': {'running', 'pin', 'nextpin', 'grubpin',
                                                                               'esp'},
            'pin': {'before', 'pinned', 'nextboot', 'esp', 'boots'}, 'unpin': {'pin'}}[v['action']]
    if not want <= set(one):
        raise _Odd('a part of the answer is missing')
    if v['action'] == 'pin':
        res['_complete'] = res['pinned'] == v['running'] and res['boots'] == (v['next'] or v['running']) and \
            res['nextboot'] == (v['next'] or '-') and 'undone' not in one
        res['_why'] = 'the pins read back other than asked for'
    elif v['action'] == 'unpin':
        res['_complete'] = res['pin'] == v['before']
        res['_why'] = f"the pin reads {res['pin']}, not {v['before']}"
    else:
        res['_complete'] = True


def _p_kq(call, res, got):
    v = call.values
    res.update(sha=None, match=None, seen=None, cloned=False, punched=None, errors=None, orphans=0, lines=[],
               cleaned=False, modules=None, unread=None)
    told = set()
    for verb, m in got:
        if verb == 'line':
            res['lines'].append(m.group(1))
            continue
        if verb == 'module':
            mods = res['modules'] = res['modules'] or {}
            if m.group(1) in mods or m.group(1) not in P.BOOT_MODULES:
                raise _Odd('a module is answered twice, or one PegaProx did not ask for')
            mods[m.group(1)] = m.group(2) == '1'
            continue
        if verb in told:
            raise _Odd(f'{verb} is answered twice')
        told.add(verb)
        if verb == 'sum':
            res['sha'] = m.group(1)
        elif verb == 'match':
            res['match'] = m.group(1) == '1'
        elif verb == 'seen':
            res['seen'] = int(m.group(1))
        elif verb == 'cloned':
            res['cloned'] = True
        elif verb == 'punched':
            res['punched'] = {'blocks_before': int(m.group(1)), 'size_before': int(m.group(2)),
                              'blocks_after': int(m.group(3)), 'size_after': int(m.group(4))}
        elif verb == 'errors':
            res['errors'] = int(m.group(1))
        elif verb == 'orphans':
            res['orphans'] = int(m.group(1))
        elif verb == 'unread':
            res['unread'] = m.group(1)
        elif verb == 'cleaned':
            res['cleaned'] = True
    if res['status'] != 'ok':
        return
    if v['action'] == 'modules':
        if told or set(res['modules'] or ()) != set(P.BOOT_MODULES):
            raise _Odd('the answer does not name every module')
        res['_complete'] = True
        return
    need = {'write': 'sum', 'verify': 'match', 'pingpong': 'seen', 'reflink': 'cloned', 'punch': 'punched',
            'kmsg': 'errors', 'clean': 'cleaned'}[v['action']]
    # a kernel log the step could not read whole comes without a count, and without lines
    if v['action'] == 'kmsg' and 'unread' in told:
        if told != {'unread'} or res['lines']:
            raise _Odd('a kernel log that was not read comes with counts')
        res['_complete'] = True
        return
    # the refused orphans come with the kernel log alone, as a note beside its errors
    if told - ({'orphans'} if v['action'] == 'kmsg' else set()) != {need}:
        raise _Odd(f'the answer of {v["action"]} is not {need} alone')
    res['_complete'] = True


_PARSE = {'mkfs': _p_mkfs, 'superblock': _p_superblock, 'region': _p_region, 'units': _p_units, 'mount': _p_mount,
          'probe': _p_probe, 'verify': _p_verify, 'apt': _p_apt, 'member': _p_member, 'slotwatch': _p_slotwatch,
          'san-setup': _p_san, 'reach': _p_reach, 'grow': _p_grow, 'clone': _p_clone, 'locks': _p_locks,
          'fsck': _p_fsck, 'slots': _p_slots, 'subdisk': _p_subdisk, 'kernel': _p_kernel, 'kq': _p_kq,
          'vmguard': _p_vmguard}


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
