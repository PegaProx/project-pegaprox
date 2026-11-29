# -*- coding: utf-8 -*-
"""What an OCFS2 node looks like from the inside, read in one SSH call - MK Nov 2026

One bash script per node, run as root through nodejobs.NodeShell. It reads and never
writes: packages, kernel modules, the o2cb configuration and what the kernel made of it
(configfs, the heartbeat in debugfs), the units, the OCFS2 mounts, iSCSI and FC sessions,
the multipath maps and the block devices under them, kernel messages, the firewall files.
The script is fixed text: nothing PegaProx learnt from a node or a user is put into it.

The answer is framed so that a node cannot fake its shape:

    ~~pp-ocfs2-probe 1          the script started
    ~~s <section>               a section begins
    |<line>                     every line a command printed, with '|' in front
    ~~cut                       the section ran over its byte cap and was cut
    ~~e <section> <rc>          the section ended; 0 ran, 69 tool not installed,
                                124/137 its deadline passed, anything else failed
    ~~end pp-ocfs2-probe        the script came to its end

An answer without the end line, a section without its end line, one that was cut, or one
whose lines cannot be read is unknown: never healthy and never "nothing there". Commands
that read a block device or a cluster filesystem (stat and df of a mount, wipefs, blkid,
pvs, mounted.ocfs2) can hang in the kernel where no signal reaches them, so they run
behind a pipe the script stops reading after a few seconds ("hanging").

parse_probe() turns an answer into a dict of sections, each a dict with 'state'
('ok', 'absent' when the tool is not installed, 'unknown') and 'error', plus the fields
documented at its parse function. probe_node() opens the shell, runs the script and parses.

The deep check of one LUN (first and last 16 MiB, 256 samples, SCSI-3 registrations) is a
script of its own with its own deadline: DEEP_SCRIPT, run_deep_check(), parse_deep().
"""

import copy
import ipaddress
import re

from pegaprox.core import multipath_parse
from pegaprox.core import nodejobs

FORMAT = '1'
HEADER = '~~pp-ocfs2-probe ' + FORMAT
SENTINEL = '~~end pp-ocfs2-probe'
DEEP_HEADER = '~~pp-ocfs2-deep ' + FORMAT
DEEP_SENTINEL = '~~end pp-ocfs2-deep'

# deadlines of the whole call; each section has a shorter one of its own. A login takes
# up to 15 s and the `id -u` behind it another 15
LOGIN_TIMEOUT = 30
HEALTH_TIMEOUT = 90
FULL_TIMEOUT = 180
DEEP_TIMEOUT = 150

RC_ABSENT = 69          # EX_UNAVAILABLE: the section's tool is not installed
RC_TIMEOUT = (124, 137)

# (name, seconds, byte cap, function) in the order the script runs them
_HEALTH_SECTIONS = (
    ('host', 10, 4096, '_host'),
    ('packages', 20, 8192, '_packages'),
    ('modules', 20, 16384, '_modules'),
    ('cluster_conf', 10, 65536, '_cluster_conf'),
    ('o2cb_conf', 10, 8192, '_o2cb_conf'),
    ('configfs', 10, 65536, '_configfs'),
    ('o2hb', 10, 32768, '_o2hb'),
    ('units', 20, 65536, '_units'),
    ('mounts', 50, 65536, '_mounts'),
    ('fs_state', 10, 65536, '_fs_state'),
    ('iscsi', 15, 512 * 1024, '_iscsi'),
    ('iscsi_sys', 10, 512 * 1024, '_iscsi_sys'),
    ('fc', 10, 256 * 1024, '_fc'),
    # the same size as the multipath status allows: a thousand LUNs on four paths
    ('multipath', 20, 4 * 1024 * 1024, '_multipath'),
    ('mp_extra', 15, 512 * 1024, '_mp_extra'),
    ('blockdev', 20, 1024 * 1024, '_blockdev'),
    ('kmsg', 10, 131072, '_kmsg'),
    ('fw_status', 15, 4096, '_fw_status'),
    ('cluster_fw', 10, 262144, '_cluster_fw'),
    ('host_fw', 10, 65536, '_host_fw'),
    ('net', 10, 65536, '_net'),
    ('pp_conf', 10, 65536, '_pp_conf'),
)
# what the LUN list and the discovery need besides: these read every multipath map or
# every block device, too much for a run every five minutes
_FULL_SECTIONS = (
    ('signatures', 120, 4 * 1024 * 1024, '_signatures'),
    ('pvs', 40, 262144, '_pvs'),
    ('ocfs2_devs', 40, 1024 * 1024, '_ocfs2_devs'),
)
HEALTH_SECTIONS = tuple(s[0] for s in _HEALTH_SECTIONS)
FULL_SECTIONS = HEALTH_SECTIONS + tuple(s[0] for s in _FULL_SECTIONS)

# the answer as a whole: every cap plus its markers, with room to spare. A cut answer has
# no end line and reads as unknown, so these must never be the limit that bites
_FRAME_SLACK = 64 * 1024
HEALTH_OUT_MAX = sum(s[2] for s in _HEALTH_SECTIONS) + _FRAME_SLACK
FULL_OUT_MAX = HEALTH_OUT_MAX + sum(s[2] for s in _FULL_SECTIONS)
DEEP_OUT_MAX = 256 * 1024

# what a value of a node may look like before anything uses it
_INT = re.compile(r'^[0-9]{1,15}\Z')
_SINT = re.compile(r'^-?[0-9]{1,15}\Z')
_HOST = re.compile(r'^[A-Za-z0-9][A-Za-z0-9-]{0,62}\Z')
_NODE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9.-]{0,62}\Z')
_KVER = re.compile(r'^[0-9][A-Za-z0-9.+_~-]{0,63}\Z')
_CLUSTER = re.compile(r'^[A-Za-z0-9_.-]{1,16}\Z')
_UUID32 = re.compile(r'^[0-9A-Fa-f]{32}\Z')
_DM = multipath_parse.DM_DEV
_WWID = multipath_parse.SAFE_NAME
_BLK = re.compile(r'^[A-Za-z0-9._:-]{1,32}\Z')
_MAJMIN = re.compile(r'^[0-9]{1,5}:[0-9]{1,8}\Z')
_SID = re.compile(r'^session[0-9]{1,8}\Z')
_RPORT = re.compile(r'^rport-[0-9]{1,5}:[0-9]{1,5}-[0-9]{1,8}\Z')
_IQN = re.compile(r'^(iqn\.\d{4}-\d{2}\.[a-z0-9.\-]+(?::[\x21-\x7e]{1,200})?|eui\.[0-9a-fA-F]{16}'
                  r'|naa\.[0-9a-fA-F]{16,32})\Z')
_WORD = re.compile(r'^[\x21-\x7e]{1,64}\Z')
_DEBVER = re.compile(r'^[0-9][A-Za-z0-9.+~:-]{0,63}\Z')
_PKG = re.compile(r'^[a-z0-9][a-z0-9+.-]{0,63}\Z')
_STOREID = re.compile(r'^[A-Za-z][A-Za-z0-9_.-]{0,62}[A-Za-z0-9]\Z|^[A-Za-z]\Z')
_SECTION = re.compile(r'^[a-z][a-z0-9_]{0,31}\Z')
_HEX = re.compile(r'^0x[0-9a-fA-F]{1,16}\Z')
_KEY = re.compile(r'^[A-Z][A-Z0-9_]{0,31}\Z')
_ESC = re.compile(r'\\x([0-9a-fA-F]{2})')
_LABEL = re.compile(r'^[\x21-\x7e](?:[\x20-\x7e]{0,62}[\x21-\x7e])?\Z')
_CONF_VALUES = (
    ('clusters', 'name', _CLUSTER), ('clusters', 'heartbeat_mode', re.compile(r'^(local|global)\Z')),
    ('heartbeats', 'cluster', _CLUSTER), ('heartbeats', 'region', _UUID32),
    ('nodes', 'cluster', _CLUSTER), ('nodes', 'name', _HOST), ('nodes', 'number', re.compile(r'^[0-9]{1,3}\Z')),
)

PACKAGES = ('pve-manager', 'qemu-server', 'pve-qemu-kvm', 'libpve-storage-perl',
            'ocfs2-tools', 'multipath-tools', 'sg3-utils', 'open-iscsi')
UNITS = ('o2cb.service', 'ocfs2.service', 'pegaprox-ocfs2-san.service',
         'pegaprox-ocfs2-gate.service', 'pegaprox-ocfs2-retry.timer', 'fstrim.timer')
O2CB_KEYS = ('O2CB_ENABLED', 'O2CB_STACK', 'O2CB_BOOTCLUSTER', 'O2CB_HEARTBEAT_THRESHOLD',
             'O2CB_IDLE_TIMEOUT_MS', 'O2CB_KEEPALIVE_DELAY_MS', 'O2CB_RECONNECT_DELAY_MS')
KMSG_KINDS = (
    # (kind, pattern) - the first that matches a line counts it
    # the io_uring probe of a datastore job (qemu-io) fails like this on purpose; a guest logs as kvm
    ('probe_direct_io', re.compile(r'\(qemu-io,[0-9]+,[0-9]+\):ocfs2_dio_end_io:[0-9]+ ERROR: Direct IO failed')),
    ('direct_io_failed', re.compile(r'Direct IO failed')),
    ('beyond_end', re.compile(r'beyond end of device')),
    ('no_free_slots', re.compile(r'no free slots', re.I)),
    ('read_only', re.compile(r'OCFS2: File system is now read-only')),
    ('dm_io_error', re.compile(r'I/O error, dev dm-[0-9]+|Buffer I/O error on dev dm-[0-9]+')),
    ('ocfs2_error', re.compile(r'OCFS2: ERROR|\):ocfs2_[a-z0-9_]+:[0-9]+ ERROR')),
    ('o2hb', re.compile(r'\bo2hb\b')),
    ('o2net', re.compile(r'\bo2net\b')),
    ('o2dlm', re.compile(r'\bo2dlm\b')),
)


# ---------------------------------------------------------------------------
# the script
# ---------------------------------------------------------------------------

# the frame, and the two helpers every section uses. _v reads the first line of a file
# into $v with anything but visible ASCII as '?', or '-' when there is nothing; _t keeps
# spaces (a vendor or a model). No subshell for either: a node with a thousand maps reads
# a few thousand of these
_FRAME = r'''export LC_ALL=C
umask 077
# the cap counts what leaves, the '|' included
_cap() {
  head -c $(($1 + 1)) | awk -v max="$1" '{ n += length($0) + 2; if (n > max) { print "~~cut"; exit } print "|" $0 }'
}
_sec() {
  printf '~~s %s\n' "$1"
  timeout -k 2 "$2" bash -c "$4" 2>/dev/null </dev/null | _cap "$3"
  printf '~~e %s %s\n' "$1" "${PIPESTATUS[0]}"
}
_v() { v=; [ -r "$1" ] && IFS= read -r v < "$1"; v=${v//[![:graph:]]/?}; v=${v:--}; }
_t() { v=; [ -r "$1" ] && IFS= read -r v < "$1"; v=${v//[![:print:]]/?}; v=${v:--}; }
# A read of a block device or of a cluster filesystem can wait in the kernel where no
# signal reaches it, and timeout(1) would wait with it. Such a command runs behind a pipe
# that is given up after $2 seconds without a line: whatever is stuck stays stuck, the
# probe goes on. Its lines come back as "<tag> | <line>", then "<tag> rc <n>", or
# "<tag> hanging" / "<tag> noend" / "<tag> cut".
_bnd() {
  local tag=$1 t=$2 fd line s n=0 end="~~rc$RANDOM$RANDOM"
  shift 2
  exec {fd}< <("$@" 2>/dev/null </dev/null; printf '\n%s %s\n' "$end" "$?")
  while :; do
    IFS= read -r -t "$t" -u "$fd" line
    s=$?
    if [ "$s" -ne 0 ]; then
      if [ "$s" -gt 128 ]; then printf '%s hanging\n' "$tag"; else printf '%s noend\n' "$tag"; fi
      break
    fi
    case $line in
      "$end "*) printf '%s rc %s\n' "$tag" "${line#"$end "}"; break ;;
    esac
    n=$((n + 1))
    if [ "$n" -gt 4000 ]; then printf '%s cut\n' "$tag"; break; fi
    printf '%s | %s\n' "$tag" "$line"
  done
  exec {fd}<&-
}
'''

_HEALTH_FUNCS = r'''_host() {
  local h k
  h=$(hostname -s 2>/dev/null)
  k=$(uname -r 2>/dev/null)
  printf 'hostname %s\n' "${h//[![:graph:]]/?}"
  printf 'kernel %s\n' "${k//[![:graph:]]/?}"
}
# dpkg's ${Status} is "want flag state": "hold ok installed" is a held package, and that is
# what apt-mark hold sets
_packages() {
  command -v dpkg-query >/dev/null 2>&1 || return 69
  local p l
  for p in pve-manager qemu-server pve-qemu-kvm libpve-storage-perl ocfs2-tools multipath-tools sg3-utils open-iscsi; do
    if l=$(dpkg-query -W -f='v=${Version} s=${Status}' "$p" 2>/dev/null); then
      printf 'pkg %s %s\n' "$p" "${l//[![:print:]]/?}"
    else
      printf 'nopkg %s\n' "$p"
    fi
  done
}
_modules() {
  local k n=0 f a b r
  r=$(uname -r 2>/dev/null)
  printf 'running %s\n' "${r//[![:graph:]]/?}"
  for k in /lib/modules/*/; do
    [ -d "$k" ] || continue
    n=$((n + 1))
    if [ "$n" -gt 64 ]; then echo more; break; fi
    a=0; b=0
    while IFS= read -r f; do
      case $f in ocfs2.ko*) a=1 ;; ocfs2_stack_o2cb.ko*) b=1 ;; esac
    done < <(find "$k" \( -name 'ocfs2.ko*' -o -name 'ocfs2_stack_o2cb.ko*' \) -printf '%f\n' 2>/dev/null)
    k=${k%/}; k=${k##*/}
    printf 'kmod %s %s %s\n' "${k//[![:graph:]]/?}" "$a" "$b"
  done
}
_cluster_conf() {
  local f=/etc/ocfs2/cluster.conf s
  [ -e "$f" ] || { echo absent; return 0; }
  s=$(sha256sum < "$f") || return 1
  printf 'present %s\n' "${s%% *}"
  cat -- "$f"
}
_o2cb_conf() {
  if [ -e /etc/default/o2cb ]; then
    echo 'default 1'
    grep -E '^[[:space:]]*O2CB_[A-Z_]+=' /etc/default/o2cb | head -n 40 | sed 's/^[[:space:]]*/kv /'
  else
    echo 'default 0'
  fi
  if [ -e /etc/sysconfig/o2cb ]; then echo 'sysconfig 1'; else echo 'sysconfig 0'; fi
}
_configfs() {
  local base=/sys/kernel/config/cluster c n f nd nn r ru x
  [ -d "$base" ] || { echo 'configfs 0'; return 0; }
  echo 'configfs 1'
  for c in "$base"/*/; do
    [ -d "$c" ] || continue
    n=${c%/}; n=${n##*/}; n=${n//[![:graph:]]/?}
    printf 'cluster %s\n' "$n"
    for f in fence_method idle_timeout_ms keepalive_delay_ms reconnect_delay_ms heartbeat/mode heartbeat/dead_threshold; do
      _v "$c$f"
      printf 'attr %s %s %s\n' "$n" "${f/heartbeat\//hb_}" "$v"
    done
    for nd in "$c"node/*/; do
      [ -d "$nd" ] || continue
      nn=${nd%/}; nn=${nn##*/}; nn=${nn//[![:graph:]]/?}
      set --
      for x in num ipv4_address ipv4_port local; do _v "$nd$x"; set -- "$@" "$v"; done
      printf 'node %s %s %s %s %s %s\n' "$n" "$nn" "$@"
    done
    for r in "$c"heartbeat/*/; do
      [ -d "$r" ] || continue
      ru=${r%/}; ru=${ru##*/}; ru=${ru//[![:graph:]]/?}
      set --
      for x in dev blocks pid start_block block_bytes; do _v "$r$x"; set -- "$@" "$v"; done
      printf 'region %s %s %s %s %s %s %s\n' "$n" "$ru" "$@"
    done
  done
}
_o2hb() {
  local d=/sys/kernel/debug/o2hb f l r ru x
  if grep -qs ' /sys/kernel/debug debugfs ' /proc/self/mounts; then echo 'debugfs 1'; else echo 'debugfs 0'; fi
  [ -d "$d" ] || { echo 'o2hb 0'; return 0; }
  echo 'o2hb 1'
  for f in live_regions quorum_regions failed_regions livenodes; do
    if [ -r "$d/$f" ]; then
      l=$(head -c 4096 "$d/$f" | tr -s '\n\t ' '   ')
      printf '%s = %s\n' "$f" "${l//[![:print:]]/?}"
    else
      printf '%s ?\n' "$f"
    fi
  done
  for r in "$d"/*/; do
    [ -d "$r" ] || continue
    ru=${r%/}; ru=${ru##*/}; ru=${ru//[![:graph:]]/?}
    set --
    for x in num elapsed_time_in_ms pinned; do _v "$r$x"; set -- "$@" "$v"; done
    l=; [ -r "${r}livenodes" ] && l=$(head -c 4096 "${r}livenodes" | tr -s '\n\t ' '   ')
    printf 'hbregion %s %s %s %s = %s\n' "$ru" "$@" "${l//[![:print:]]/?}"
  done
}
_units() {
  local u e a l s x out rc
  for u in o2cb.service ocfs2.service pegaprox-ocfs2-san.service pegaprox-ocfs2-gate.service pegaprox-ocfs2-retry.timer fstrim.timer; do
    e=$(systemctl is-enabled "$u" 2>/dev/null); a=$(systemctl is-active "$u" 2>/dev/null)
    e=${e//[![:graph:]]/?}; a=${a//[![:graph:]]/?}
    printf 'unit %s %s %s\n' "$u" "${e:--}" "${a:--}"
  done
  out=$(systemctl list-units --all --no-legend --plain 'pegaprox-ocfs2@*' 2>/dev/null); rc=$?
  while read -r u l a s x; do
    case $u in pegaprox-ocfs2@*.service) ;; *) continue ;; esac
    e=$(systemctl is-enabled "$u" 2>/dev/null); e=${e//[![:graph:]]/?}
    printf 'inst %s %s %s %s %s\n' "${u//[![:graph:]]/?}" "${l//[![:graph:]]/?}" "${a//[![:graph:]]/?}" "${s//[![:graph:]]/?}" "${e:--}"
  done <<< "$out"
  printf 'inst_rc %s\n' "$rc"
  for x in o2cb ocfs2; do
    if [ -e "/etc/systemd/system/$x.service.d/50-pegaprox.conf" ]; then printf 'dropin %s 1\n' "$x"; else printf 'dropin %s 0\n' "$x"; fi
  done
  for x in panic_on_oops panic; do _v "/proc/sys/kernel/$x"; printf 'sysctl %s %s\n' "$x" "$v"; done
  x=$(systemctl show fstrim.timer -p LastTriggerUSec --value 2>/dev/null)
  printf 'fstrim_last %s\n' "${x//[![:print:]]/?}"
}
_mnt_one() {
  stat -c '%F' -- "$1" && df -B1 --output=size,used,avail -- "$1"
}
# FSTYPE exactly ocfs2: ocfs2_dlmfs on /dlm is no datastore. A name findmnt had to escape
# is listed but not stat'ed: PegaProx's own mountpoints never need it
_mounts() {
  command -v findmnt >/dev/null 2>&1 || return 69
  local out rc t s f o m n=0 stop=$((SECONDS + 40))
  out=$(findmnt -rn -o TARGET,SOURCE,FSTYPE,OPTIONS,MAJ:MIN 2>/dev/null); rc=$?
  [ "$rc" -eq 0 ] || return "$rc"
  while IFS=' ' read -r t s f o m; do
    [ "$f" = ocfs2 ] || continue
    n=$((n + 1))
    if [ "$n" -gt 64 ]; then echo more; break; fi
    printf 'mount %s %s %s %s\n' "$t" "$s" "$m" "$o"
    case $t in
      *\\*) echo 'check skipped' ;;
      *) if [ "$SECONDS" -lt "$stop" ]; then _bnd check 8 _mnt_one "$t"; else echo 'check late'; fi ;;
    esac
  done <<< "$out"
  printf 'mounts %s\n' "$n"
}
_fs_state() {
  local d u
  if grep -qs ' /sys/kernel/debug debugfs ' /proc/self/mounts; then echo 'debugfs 1'; else echo 'debugfs 0'; fi
  [ -d /sys/kernel/debug/ocfs2 ] || { echo 'ocfs2 0'; return 0; }
  echo 'ocfs2 1'
  for d in /sys/kernel/debug/ocfs2/*/; do
    [ -r "${d}fs_state" ] || continue
    u=${d%/}; u=${u##*/}
    printf 'fs %s\n' "${u//[![:graph:]]/?}"
    head -c 16384 "${d}fs_state" | grep -E '^ *(Device|Volume|Sizes|Cluster|Recovery|Journal|Stats|LocalAlloc|Mount) =>' | head -n 20 | sed 's/^ */= /'
  done
}
_iscsi() {
  command -v iscsiadm >/dev/null 2>&1 || return 69
  local rc
  iscsiadm -m session -P 1 2>/dev/null; rc=$?
  # 21: no session at all
  if [ "$rc" -eq 21 ]; then echo none; return 0; fi
  return "$rc"
}
_iscsi_sys() {
  local s n x d dir f
  for s in /sys/class/iscsi_session/session*; do
    [ -d "$s" ] || continue
    n=${s##*/}; n=${n//[![:graph:]]/?}
    set --
    for x in recovery_tmo state ifacename targetname; do _v "$s/$x"; set -- "$@" "$v"; done
    printf 'session %s %s %s %s %s\n' "$n" "$@"
    for d in "$s"/device/target*/*/block/*; do
      [ -e "$d" ] || continue
      d=${d##*/}; printf 'dev %s %s\n' "$n" "${d//[![:graph:]]/?}"
    done
  done
  for dir in /var/lib/iscsi/ifaces /etc/iscsi/ifaces; do
    if [ ! -d "$dir" ]; then printf 'ifacedir %s 0\n' "$dir"; continue; fi
    printf 'ifacedir %s 1\n' "$dir"
    for f in "$dir"/*; do
      [ -e "$f" ] || continue
      f=${f##*/}; printf 'iface %s %s\n' "$dir" "${f//[![:graph:]]/?}"
    done
  done
}
_fc() {
  local r n x d
  [ -d /sys/class/fc_remote_ports ] || { echo 'fc 0'; return 0; }
  echo 'fc 1'
  for r in /sys/class/fc_remote_ports/rport-*; do
    [ -d "$r" ] || continue
    n=${r##*/}; n=${n//[![:graph:]]/?}
    set --
    for x in port_state fast_io_fail_tmo dev_loss_tmo; do _v "$r/$x"; set -- "$@" "$v"; done
    printf 'rport %s %s %s %s\n' "$n" "$@"
    for d in "$r"/device/target*/*/block/*; do
      [ -e "$d" ] || continue
      d=${d##*/}; printf 'dev %s %s\n' "$n" "${d//[![:graph:]]/?}"
    done
  done
}
''' + '_multipath() {\n' + multipath_parse.STATE_PROBE + multipath_parse.MAPS_PROBE + "echo '#end'\n}\n" + r'''
# %Q is what multipathd made of no_path_retry for that map: "N chk", "on" (queue), "off".
# Of the configuration only defaults and overrides: polling_interval lives there
_mp_extra() {
  command -v multipathd >/dev/null 2>&1 || return 69
  local f
  if [ "$(systemctl is-active multipathd 2>/dev/null)" != active ]; then echo 'running 0'; return 0; fi
  echo 'running 1'
  multipathd show maps raw format '%w %Q' 2>/dev/null | sed 's/^/q /'
  printf 'q_rc %s\n' "${PIPESTATUS[0]}"
  multipathd show config 2>/dev/null | awk '
    /^(defaults|overrides)[ \t]*\{/ { s = $1; next }
    s != "" && /^\}/ { s = ""; next }
    s != "" && /^\t[a-z_]+[ \t]/ { print "cfg", s, $1, $2 }'
  printf 'cfg_rc %s\n' "${PIPESTATUS[0]}"
  for f in /etc/multipath/conf.d/*.conf; do
    [ -f "$f" ] || continue
    head -n 5 -- "$f" 2>/dev/null | grep -q '^# Managed by Proxmox VE\.' || continue
    awk '
      /blacklist_exceptions[ \t]*\{/ { e = 1 }
      e { s = $0; while (match(s, /wwid[ \t]+"?\^?[0-9A-Za-z_.:-]+/)) { w = substr(s, RSTART, RLENGTH); sub(/^wwid[ \t]+"?\^?/, "", w); print "pvewwid", w; s = substr(s, RSTART + RLENGTH) } }
      e && /\}/ { e = 0 }' "$f" | head -n 4096
  done
}
# every multipath map from sysfs: no command touches the device
_blockdev() {
  local b n u dev sz dm h s st pm p sd ser l x mm
  for b in /sys/block/dm-*; do
    _v "$b/dm/uuid"; u=$v
    case $u in mpath-*) ;; *) continue ;; esac
    n=${b##*/}; n=${n//[![:graph:]]/?}
    _v "$b/dev"; dev=$v; _v "$b/size"; sz=$v; _v "$b/queue/discard_max_bytes"; dm=$v
    printf 'map %s %s %s %s %s\n' "$n" "${u#mpath-}" "$dev" "$sz" "$dm"
    for h in "$b"/holders/*; do
      [ -e "$h" ] || continue
      h=${h##*/}; printf 'holder %s %s\n' "$n" "${h//[![:graph:]]/?}"
    done
    for s in "$b"/slaves/*; do
      [ -e "$s" ] || continue
      s=${s##*/}; s=${s//[![:graph:]]/?}
      _v "/sys/block/$s/device/state"; st=$v
      pm=-
      for p in /sys/block/"$s"/device/scsi_disk/*/provisioning_mode; do
        [ -r "$p" ] && { _v "$p"; pm=$v; }
      done
      _v "/sys/block/$s/dev"; sd=$v
      ser=
      if [ -r "/run/udev/data/b$sd" ]; then
        while IFS= read -r l; do
          case $l in E:ID_SCSI_SERIAL=*) ser=${l#*=}; break ;; E:ID_SERIAL_SHORT=*) ser=${l#*=} ;; esac
        done < "/run/udev/data/b$sd"
      fi
      ser=${ser//[![:graph:]]/?}
      printf 'slave %s %s %s %s\n' "$n" "$s" "$st" "$pm"
      _t "/sys/block/$s/device/vendor"; printf 'vendor %s %s %s\n' "$n" "$s" "$v"
      _t "/sys/block/$s/device/model"; printf 'model %s %s %s\n' "$n" "$s" "$v"
      printf 'serial %s %s %s\n' "$n" "$s" "${ser:--}"
    done
  done
  while read -r _ _ mm _; do printf 'mnt %s\n' "${mm//[![:graph:]]/?}"; done < /proc/self/mountinfo
  while read -r x _; do [ "$x" = Filename ] || printf 'swap %s\n' "${x//[![:graph:]]/?}"; done < /proc/swaps
  echo 'done'
}
# the ring buffer, not the journal: a node that logs its firewall to the kernel has a
# journal of millions of kernel lines, and this runs every five minutes
_kmsg() {
  { dmesg --time-format iso 2>/dev/null; printf '~~klog %s\n' "$?"; } |
    grep -E -e '^~~klog ' -e 'o2hb|o2net|o2dlm|o2cb|o2quo|ocfs2|OCFS2|Direct IO failed|beyond end of device|no free slots|I/O error, dev dm-|Buffer I/O error on dev dm-' |
    tail -n 301 | cut -c1-400
}
# its exit code differs between a stopped and a running firewall: the Status line says it
_fw_status() {
  command -v pve-firewall >/dev/null 2>&1 || return 69
  pve-firewall status 2>/dev/null
  return 0
}
# a file on pmxcfs: with /etc/pve not mounted its absence says nothing
_pmx_file() {
  if ! mountpoint -q /etc/pve 2>/dev/null; then echo unreadable; return 0; fi
  if [ -e "$1" ]; then echo present; cat -- "$1"; else echo absent; fi
}
_cluster_fw() { _pmx_file /etc/pve/firewall/cluster.fw; }
_host_fw() { _pmx_file /etc/pve/local/host.fw; }
_net() {
  local i a x k l c
  ip -o -4 addr show 2>/dev/null | while read -r x i x a x; do printf 'addr %s %s\n' "${i//[![:graph:]]/?}" "${a//[![:graph:]]/?}"; done
  printf 'addr_rc %s\n' "${PIPESTATUS[0]}"
  for i in /sys/class/net/*; do
    [ -e "$i" ] || continue
    x=${i##*/}
    k=other
    [ -e "$i/device" ] && k=phys
    [ -e "/proc/net/vlan/$x" ] && k=vlan
    [ -d "$i/bonding" ] && k=bond
    [ -d "$i/bridge" ] && k=bridge
    l=
    for c in "$i"/lower_*; do [ -e "$c" ] && l="$l ${c##*/lower_}"; done
    printf 'if %s %s%s\n' "${x//[![:graph:]]/?}" "$k" "${l//[![:print:]]/?}"
  done
  if command -v ss >/dev/null 2>&1; then
    printf 'listen7777 %s\n' "$(ss -Htln 'sport = :7777' 2>/dev/null | wc -l)"
  else
    echo 'listen7777 -'
  fi
}
_pp_conf() {
  local f n
  [ -d /etc/pegaprox/ocfs2 ] || { echo 'dir 0'; return 0; }
  echo 'dir 1'
  for f in /etc/pegaprox/ocfs2/*.conf; do
    [ -f "$f" ] || continue
    n=${f##*/}; printf 'file %s\n' "${n//[![:graph:]]/?}"
    head -c 8192 -- "$f" | grep -E '^[A-Z][A-Z0-9_]{0,31}=' | head -n 64 | sed 's/^/kv /'
  done
}
'''

_FULL_FUNCS = r'''_signatures() {
  command -v wipefs >/dev/null 2>&1 || return 69
  command -v blkid >/dev/null 2>&1 || return 69
  local b u n stop=$((SECONDS + 100))
  for b in /sys/block/dm-*; do
    _v "$b/dm/uuid"; u=$v
    case $u in mpath-*) ;; *) continue ;; esac
    n=${b##*/}
    case $n in dm-[0-9]*) ;; *) continue ;; esac
    if [ "$SECONDS" -ge "$stop" ]; then printf 'late %s\n' "$n"; continue; fi
    printf 'dev %s\n' "$n"
    _bnd wipefs 6 wipefs -n -- "/dev/$n"
    _bnd blkid 6 blkid -p -o export -- "/dev/$n"
  done
  echo 'done'
}
_pv_list() {
  local out rc p g r
  out=$(pvs --readonly --noheadings -o pv_name,vg_name 2>/dev/null); rc=$?
  while read -r p g; do
    [ -n "$p" ] || continue
    r=$(readlink -f -- "$p" 2>/dev/null); r=${r##*/}
    printf 'pv %s %s\n' "${r//[![:graph:]]/?}" "${g:--}"
  done <<< "$out"
  return "$rc"
}
_pvs() {
  command -v pvs >/dev/null 2>&1 || return 69
  _bnd pvs 25 _pv_list
}
_ocfs2_devs() {
  command -v mounted.ocfs2 >/dev/null 2>&1 || return 69
  _bnd scan 25 mounted.ocfs2 -d
}
'''


def _functions(text):
    return re.findall(r'^(_[a-z0-9_]+)\(\) \{', text, re.M)


def _script(sections, funcs, header, sentinel):
    names = _functions(_FRAME) + _functions(funcs)
    body = [_FRAME, funcs, 'export -f ' + ' '.join(n for n in names if n not in ('_cap', '_sec')),
            f"echo '{header}'"]
    for name, secs, cap, fn in sections:
        body.append(f'_sec {name} {secs} {cap} {fn}')
    body.append(f"echo '{sentinel}'")
    return '\n'.join(body) + '\n'


HEALTH_SCRIPT = _script(_HEALTH_SECTIONS, _HEALTH_FUNCS, HEADER, SENTINEL)
FULL_SCRIPT = _script(_HEALTH_SECTIONS + _FULL_SECTIONS, _HEALTH_FUNCS + _FULL_FUNCS, HEADER, SENTINEL)


# ---------------------------------------------------------------------------
# the frame of an answer
# ---------------------------------------------------------------------------

def split_answer(out, header=HEADER, sentinel=SENTINEL):
    """(sections, error) of a framed answer. sections: {name: {'state', 'rc', 'lines'}} with
    state 'ok', 'absent', 'timeout', 'failed' or 'cut'; error is None, or why the answer as
    a whole cannot be read (then sections is empty).

    Parsing starts at the last header line: whatever a login printed before the script ran
    (a banner of ~/.bashrc) cannot pose as part of the answer. A line outside the frame, or
    anything after the end line, makes the whole answer unreadable."""
    lines = str(out or '').split('\n')
    start = None
    for i, line in enumerate(lines):
        if line.rstrip('\r') == header:
            start = i
    if start is None:
        return {}, 'the answer has no probe header'
    tail = [ln for ln in lines[start + 1:]]
    while tail and not tail[-1].strip():
        tail.pop()
    if not tail or tail[-1] != sentinel:
        return {}, 'the answer did not come to its end'
    sections, cur, seen = {}, None, set()
    for line in tail[:-1]:
        if line.startswith('|'):
            if cur is None:
                return {}, 'a line of the answer stands outside any section'
            if cur['state'] != 'cut':
                cur['lines'].append(line[1:])
            continue
        if line == '~~cut':
            if cur is None:
                return {}, 'a line of the answer stands outside any section'
            cur['state'] = 'cut'
            continue
        if line.startswith('~~s '):
            name = line[4:]
            if cur is not None:
                cur['state'] = 'cut'          # a section that never said it ended
            if not _SECTION.match(name):
                return {}, 'the answer names a section that cannot be one'
            cur = {'state': 'open', 'rc': None, 'lines': []}
            if name in seen:
                # the same section twice is not an answer for it
                sections[name] = {'state': 'cut', 'rc': None, 'lines': []}
                cur = {'state': 'cut', 'rc': None, 'lines': [], '_dup': True}
            else:
                seen.add(name)
                sections[name] = cur
            cur['_name'] = name
            continue
        if line.startswith('~~e '):
            parts = line.split(' ')
            if cur is None or len(parts) != 3 or parts[1] != cur.get('_name') or not _INT.match(parts[2]):
                return {}, 'the answer has a section end that matches no section'
            rc = int(parts[2])
            cur['rc'] = rc
            if cur['state'] == 'open':
                cur['state'] = ('ok' if rc == 0 else 'absent' if rc == RC_ABSENT
                                else 'timeout' if rc in RC_TIMEOUT else 'failed')
            cur = None
            continue
        return {}, 'a line of the answer stands outside the frame'
    if cur is not None:
        cur['state'] = 'cut'
    for sec in sections.values():
        sec.pop('_name', None)
        sec.pop('_dup', None)
    return sections, None


def _why(sec):
    if sec is None:
        return 'the node did not answer this part'
    return {'cut': 'the answer of this part was cut short',
            'timeout': 'this part did not finish in time',
            'failed': f"this part failed (exit code {sec.get('rc')})"}.get(sec['state'], 'not readable')


def _blank(state='unknown', error=None, **fields):
    out = {'state': state, 'error': error}
    out.update(fields)
    return out


def _fresh(defaults):
    # every result gets lists and dicts of its own: a caller that adds to the empty list
    # of one unknown section must not add to all of them
    return copy.deepcopy(defaults)


class _Odd(ValueError):
    """A line of a section that is not what the script prints: the section is unknown."""


def _body(sec, defaults):
    """(lines, None) for a section that ran, or (None, result) for one that did not. A
    section whose tool is missing comes back as 'absent' with the defaults."""
    if sec is None or sec['state'] not in ('ok', 'absent'):
        return None, _blank('unknown', _why(sec), **_fresh(defaults))
    if sec['state'] == 'absent':
        return None, _blank('absent', None, **_fresh(defaults))
    return sec['lines'], None


def _int(text, lo=None, hi=None):
    if not isinstance(text, str) or not _INT.match(text):
        raise _Odd(f'not a number: {text[:40]!r}' if isinstance(text, str) else 'not a number')
    n = int(text)
    if (lo is not None and n < lo) or (hi is not None and n > hi):
        raise _Odd(f'out of range: {n}')
    return n


def _opt_int(text, lo=None, hi=None):
    return None if text == '-' else _int(text, lo, hi)


def _ipv4(text):
    try:
        return str(ipaddress.IPv4Address(text))
    except (ipaddress.AddressValueError, ValueError, TypeError):
        raise _Odd('not an IPv4 address')


def unescape(text):
    """A value findmnt -r printed, its \\xHH escapes turned back into characters."""
    return _ESC.sub(lambda m: chr(int(m.group(1), 16)), text)


def label(text):
    """A filesystem label as tunefs.ocfs2 -L may have set it, None for none and for one
    with anything but printable ASCII in it: it can end up as the name of a datastore."""
    text = (text or '').strip()
    return text if _LABEL.match(text) else None


def _guard(fn):
    """A parse function that turns any unreadable line into an unknown section."""
    def run(sec, *args):
        try:
            return fn(sec, *args)
        except _Odd as e:
            return _blank('unknown', f'a line could not be read ({e})', **_fresh(fn.defaults))
    run.__name__, run.__doc__, run.defaults = fn.__name__, fn.__doc__, fn.defaults
    return run


def _defaults(**d):
    def wrap(fn):
        fn.defaults = d
        return _guard(fn)
    return wrap


# ---------------------------------------------------------------------------
# one parse function per section
# ---------------------------------------------------------------------------

@_defaults(hostname=None, kernel=None)
def parse_host(sec):
    """hostname (str, `hostname -s`), kernel (str, `uname -r`)."""
    lines, bad = _body(sec, parse_host.defaults)
    if bad:
        return bad
    got = {}
    for line in lines:
        key, _sp, val = line.partition(' ')
        if key not in ('hostname', 'kernel') or key in got:
            raise _Odd(key[:20])
        got[key] = val
    if not _HOST.match(got.get('hostname', '')):
        raise _Odd('host name')
    if not _KVER.match(got.get('kernel', '')):
        raise _Odd('kernel release')
    return _blank('ok', hostname=got['hostname'], kernel=got['kernel'])


def package_state(status):
    """(installed, held, broken) of dpkg's "want flag state". A held package counts as
    installed; a flag other than ok, or a state halfway, is broken."""
    words = status.split()
    if len(words) != 3:
        return False, False, True
    want, flag, state = words
    installed = flag == 'ok' and state == 'installed'
    broken = flag != 'ok' or state in ('half-installed', 'half-configured', 'unpacked',
                                       'triggers-awaited', 'triggers-pending')
    return installed, want == 'hold', broken


@_defaults(packages={})
def parse_packages(sec):
    """packages: {name: {'installed' bool, 'held' bool, 'broken' bool, 'version' str|None,
    'status' str}} for every name in PACKAGES; one the node does not know has
    installed False and version None."""
    lines, bad = _body(sec, parse_packages.defaults)
    if bad:
        return bad
    out = {}
    for line in lines:
        parts = line.split(' ', 2)
        if parts[0] == 'nopkg' and len(parts) == 2 and parts[1] in PACKAGES:
            out[parts[1]] = {'installed': False, 'held': False, 'broken': False, 'version': None,
                             'status': 'not known to dpkg'}
            continue
        if parts[0] != 'pkg' or len(parts) != 3 or parts[1] not in PACKAGES:
            raise _Odd(parts[0][:20])
        m = re.match(r'^v=(\S*) s=(.{0,80})\Z', parts[2])
        if not m:
            raise _Odd('package line')
        version, status = m.group(1), m.group(2).strip()
        if version and not _DEBVER.match(version):
            raise _Odd('package version')
        installed, held, broken = package_state(status)
        out[parts[1]] = {'installed': installed, 'held': held, 'broken': broken,
                         'version': version or None, 'status': status}
    missing = [p for p in PACKAGES if p not in out]
    if missing:
        raise _Odd('no line for ' + ', '.join(missing))
    return _blank('ok', packages=out)


def _kver_key(k):
    # 7.0.14-26-pve after 7.0.6-2-pve: numbers compare as numbers
    return [(0, int(t)) if t.isdigit() else (1, t) for t in re.split(r'([0-9]+)', k) if t]


@_defaults(running=None, kernels={}, newest=None, running_ok=None, newest_ok=None, more=False)
def parse_modules(sec):
    """running (str), kernels {release: {'ocfs2' bool, 'stack_o2cb' bool}}, newest (the
    highest release under /lib/modules, what the next boot most likely takes), running_ok and
    newest_ok (both modules there), more (over 64 releases, the list is cut: newest unknown)."""
    lines, bad = _body(sec, parse_modules.defaults)
    if bad:
        return bad
    running, kernels, more = None, {}, False
    for line in lines:
        parts = line.split(' ')
        if parts[0] == 'running' and len(parts) == 2 and running is None:
            running = parts[1]
        elif parts[0] == 'kmod' and len(parts) == 4 and parts[2] in '01' and parts[3] in '01':
            if not _KVER.match(parts[1]):
                raise _Odd('kernel release')
            kernels[parts[1]] = {'ocfs2': parts[2] == '1', 'stack_o2cb': parts[3] == '1'}
        elif line == 'more':
            more = True
        else:
            raise _Odd(parts[0][:20])
    if not running or not _KVER.match(running):
        raise _Odd('running kernel')
    newest = None if more or not kernels else max(kernels, key=_kver_key)

    def ok(k):
        m = kernels.get(k)
        return bool(m and m['ocfs2'] and m['stack_o2cb']) if k else None
    # the running kernel without a /lib/modules entry has no modules to load
    running_ok = ok(running) if running in kernels else (False if not more else None)
    return _blank('ok', running=running, kernels=kernels, newest=newest, running_ok=running_ok,
                  newest_ok=ok(newest), more=more)


def parse_cluster_conf_text(text):
    """The stanzas of an o2cb cluster.conf: {'clusters': [{key: value}], 'heartbeats': [...],
    'nodes': [...]}, values as strings. ValueError on a line that is neither a stanza head,
    an indented key = value nor empty, and on a cluster name, node name, number or region
    that o2cb would not take."""
    out = {'clusters': [], 'heartbeats': [], 'nodes': []}
    cur = None
    kinds = {'cluster:': 'clusters', 'heartbeat:': 'heartbeats', 'node:': 'nodes'}
    for raw in text.split('\n'):
        line = raw.rstrip()
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        if line in kinds:
            cur = {}
            out[kinds[line]].append(cur)
            continue
        m = re.match(r'^[ \t]+([a-z_]{1,32})[ \t]*=[ \t]*(.{0,256})\Z', line)
        if not m or cur is None:
            raise ValueError('a line of cluster.conf is no stanza, key or value')
        cur[m.group(1)] = m.group(2).strip()
    # these become domain names, node lists and alert texts further on: only what o2cb itself
    # would take gets that far
    for kind, key, rx in _CONF_VALUES:
        for stanza in out[kind]:
            v = stanza.get(key)
            if v is not None and not rx.match(v):
                raise ValueError(f'the {key} of a {kind[:-1]} stanza in cluster.conf is not one o2cb takes')
    return out


@_defaults(present=None, sha256=None, text='', parsed=None, parse_error=None)
def parse_cluster_conf(sec):
    """present (bool), sha256 (hex of the file as it is on the node), text (str), parsed
    (see parse_cluster_conf_text, None when it could not be read: parse_error says why)."""
    lines, bad = _body(sec, parse_cluster_conf.defaults)
    if bad:
        return bad
    if not lines:
        raise _Odd('empty')
    if lines[0] == 'absent' and len(lines) == 1:
        return _blank('ok', present=False, sha256=None, text='', parsed=None, parse_error=None)
    m = re.match(r'^present ([0-9a-f]{64})\Z', lines[0])
    if not m:
        raise _Odd('first line')
    text = '\n'.join(lines[1:]) + '\n'
    try:
        parsed, why = parse_cluster_conf_text(text), None
    except ValueError as e:
        parsed, why = None, str(e)
    return _blank('ok', present=True, sha256=m.group(1), text=text, parsed=parsed, parse_error=why)


@_defaults(present=None, values={}, sysconfig=None)
def parse_o2cb_conf(sec):
    """present (bool, /etc/default/o2cb exists), values {O2CB_KEY: str} as the file has them
    (quotes taken off), sysconfig (bool, /etc/sysconfig/o2cb exists - it must not)."""
    lines, bad = _body(sec, parse_o2cb_conf.defaults)
    if bad:
        return bad
    present, values, sysconfig = None, {}, None
    for line in lines:
        if line in ('default 0', 'default 1') and present is None:
            present = line.endswith('1')
        elif line in ('sysconfig 0', 'sysconfig 1') and sysconfig is None:
            sysconfig = line.endswith('1')
        elif line.startswith('kv '):
            key, sep, val = line[3:].partition('=')
            if not sep or not _KEY.match(key):
                raise _Odd('key')
            val = val.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in '"\'':
                val = val[1:-1]
            values[key] = val[:128]
        else:
            raise _Odd(line[:20])
    if present is None or sysconfig is None:
        raise _Odd('a line is missing')
    return _blank('ok', present=present, values=values, sysconfig=sysconfig)


@_defaults(available=None, clusters={})
def parse_configfs(sec):
    """available (bool: the o2cb node manager is loaded), clusters {name: {'fence_method',
    'hb_mode' str|None, 'idle_timeout_ms', 'keepalive_delay_ms', 'reconnect_delay_ms',
    'dead_threshold' int|None, 'nodes' {name: {'num' int, 'ip' str, 'port' int, 'local' bool}},
    'regions' {UUID: {'dev' str|None, 'blocks', 'pid', 'start_block', 'block_bytes' int|None}}}}.
    UUIDs uppercase; a dev that is not dm-N or sdX is None."""
    lines, bad = _body(sec, parse_configfs.defaults)
    if bad:
        return bad
    available, clusters = None, {}
    for line in lines:
        parts = line.split(' ')
        kind = parts[0]
        if kind == 'configfs' and len(parts) == 2 and parts[1] in '01' and available is None:
            available = parts[1] == '1'
            continue
        if available is None:
            raise _Odd('no configfs line first')
        if kind == 'cluster' and len(parts) == 2:
            if not _CLUSTER.match(parts[1]) or parts[1] in clusters:
                raise _Odd('cluster name')
            clusters[parts[1]] = {'fence_method': None, 'hb_mode': None, 'idle_timeout_ms': None,
                                  'keepalive_delay_ms': None, 'reconnect_delay_ms': None,
                                  'dead_threshold': None, 'nodes': {}, 'regions': {}}
            continue
        c = clusters.get(parts[1]) if len(parts) > 1 else None
        if c is None:
            raise _Odd(kind[:20])
        if kind == 'attr' and len(parts) == 4:
            key, val = parts[2], parts[3]
            if key in ('fence_method', 'hb_mode'):
                c[key] = None if val == '-' else val if _WORD.match(val) and len(val) <= 16 else None
            elif key in ('idle_timeout_ms', 'keepalive_delay_ms', 'reconnect_delay_ms'):
                c[key] = _opt_int(val, 0, 10 ** 7)
            elif key == 'hb_dead_threshold':
                c['dead_threshold'] = _opt_int(val, 0, 10 ** 4)
            else:
                raise _Odd('attribute')
        elif kind == 'node' and len(parts) == 7:
            name = parts[2]
            if not _HOST.match(name) or name in c['nodes']:
                raise _Odd('node name')
            c['nodes'][name] = {'num': _int(parts[3], 0, 254), 'ip': _ipv4(parts[4]),
                                'port': _int(parts[5], 1, 65535), 'local': parts[6] == '1'}
        elif kind == 'region' and len(parts) == 8:
            uuid = parts[2]
            if not _UUID32.match(uuid):
                raise _Odd('region')
            dev = parts[3]
            c['regions'][uuid.upper()] = {
                'dev': dev if dev != '-' and (_DM.match(dev) or _BLK.match(dev)) else None,
                'blocks': _opt_int(parts[4]), 'pid': _opt_int(parts[5]),
                'start_block': _opt_int(parts[6]), 'block_bytes': _opt_int(parts[7])}
        else:
            raise _Odd(kind[:20])
    if available is None:
        raise _Odd('empty')
    return _blank('ok', available=available, clusters=clusters)


def _int_list(text, hi):
    out = []
    for t in text.split():
        out.append(_int(t, 0, hi))
    return sorted(set(out))


@_defaults(debugfs=None, available=None, live_regions=None, quorum_regions=None, failed_regions=None,
           livenodes=None, regions={})
def parse_o2hb(sec):
    """debugfs (bool, mounted), available (bool, the o2hb directory is there), live_regions,
    quorum_regions, failed_regions (sorted region numbers, None when the file could not be
    read), livenodes (o2cb node numbers), regions {UUID: {'num' int|None, 'elapsed_ms'
    int|None, 'pinned' int|None, 'livenodes' [int]}}."""
    lines, bad = _body(sec, parse_o2hb.defaults)
    if bad:
        return bad
    got = {'debugfs': None, 'available': None, 'regions': {}}
    for line in lines:
        if line in ('debugfs 0', 'debugfs 1') and got['debugfs'] is None:
            got['debugfs'] = line.endswith('1')
            continue
        if line in ('o2hb 0', 'o2hb 1') and got['available'] is None:
            got['available'] = line.endswith('1')
            continue
        m = re.match(r'^(live_regions|quorum_regions|failed_regions|livenodes)( = (.*)| \?)\Z', line)
        if m:
            if m.group(1) in got:
                raise _Odd('twice')
            hi = 31 if m.group(1) != 'livenodes' else 254
            got[m.group(1)] = None if m.group(3) is None else _int_list(m.group(3), hi)
            continue
        m = re.match(r'^hbregion (\S+) (\S+) (\S+) (\S+) = (.*)\Z', line)
        if m and _UUID32.match(m.group(1)):
            got['regions'][m.group(1).upper()] = {
                'num': _opt_int(m.group(2), 0, 31), 'elapsed_ms': _opt_int(m.group(3)),
                'pinned': _opt_int(m.group(4), 0, 1), 'livenodes': _int_list(m.group(5), 254)}
            continue
        raise _Odd(line[:20])
    if got['debugfs'] is None or got['available'] is None:
        raise _Odd('a line is missing')
    if got['available'] and any(k not in got for k in ('live_regions', 'quorum_regions',
                                                        'failed_regions', 'livenodes')):
        raise _Odd('a heartbeat file is missing')
    out = _blank('ok', **_fresh(parse_o2hb.defaults))
    out.update(got)
    return out


@_defaults(units={}, instances={}, instances_known=False, dropins={}, sysctl={}, fstrim_last=None)
def parse_units(sec):
    """units {unit: {'enabled' str|None, 'active' str|None}} for every unit in UNITS (None:
    systemctl gave no answer, the unit file most likely does not exist), instances
    {storeid: {'unit', 'load', 'active', 'sub', 'enabled'}} of pegaprox-ocfs2@, instances_known
    (bool: systemctl listed them), dropins {'o2cb' bool, 'ocfs2' bool}, sysctl
    {'panic_on_oops' int|None, 'panic' int|None}, fstrim_last (str|None)."""
    lines, bad = _body(sec, parse_units.defaults)
    if bad:
        return bad
    units, inst, drop, sysctl, fstrim, inst_rc = {}, {}, {}, {}, None, None
    for line in lines:
        parts = line.split(' ')
        if parts[0] == 'unit' and len(parts) == 4 and parts[1] in UNITS:
            units[parts[1]] = {'enabled': None if parts[2] == '-' else parts[2][:32],
                               'active': None if parts[3] == '-' else parts[3][:32]}
        elif parts[0] == 'inst' and len(parts) == 6:
            m = re.match(r'^pegaprox-ocfs2@(.+)\.service\Z', parts[1])
            if not m or not _STOREID.match(m.group(1)):
                raise _Odd('instance')
            inst[m.group(1)] = {'unit': parts[1], 'load': parts[2][:32], 'active': parts[3][:32],
                                'sub': parts[4][:32], 'enabled': None if parts[5] == '-' else parts[5][:32]}
        elif parts[0] == 'inst_rc' and len(parts) == 2:
            inst_rc = _int(parts[1])
        elif parts[0] == 'dropin' and len(parts) == 3 and parts[1] in ('o2cb', 'ocfs2') and parts[2] in '01':
            drop[parts[1]] = parts[2] == '1'
        elif parts[0] == 'sysctl' and len(parts) == 3 and parts[1] in ('panic_on_oops', 'panic'):
            sysctl[parts[1]] = None if parts[2] == '-' or not _SINT.match(parts[2]) else int(parts[2])
        elif parts[0] == 'fstrim_last':
            fstrim = line[len('fstrim_last '):].strip()[:64] or None
        else:
            raise _Odd(parts[0][:20])
    if set(units) != set(UNITS) or set(drop) != {'o2cb', 'ocfs2'} or set(sysctl) != {'panic_on_oops', 'panic'} \
            or inst_rc is None:
        raise _Odd('a line is missing')
    return _blank('ok', units=units, instances=inst, instances_known=inst_rc == 0, dropins=drop,
                  sysctl=sysctl, fstrim_last=fstrim)


def mount_options(opts):
    """{'list' [str], 'read_only' bool, 'localalloc_mb' int|None, 'errors' str|None,
    'heartbeat' str|None, 'cluster_stack' str|None} of a findmnt OPTIONS string."""
    items = [o for o in opts.split(',') if o]
    kv = {}
    for o in items:
        k, sep, v = o.partition('=')
        if sep:
            kv[k] = v
    la = kv.get('localalloc')
    return {'list': items, 'read_only': 'ro' in items,
            'localalloc_mb': int(la) if la and _INT.match(la) else None,
            'errors': kv.get('errors'), 'heartbeat': kv.get('heartbeat'),
            'cluster_stack': kv.get('cluster_stack')}


@_defaults(mounts=[], more=False)
def parse_mounts(sec):
    """mounts [{'target' str (unescaped), 'target_raw', 'source', 'maj_min', 'options'
    (mount_options), 'check' ('ok' | 'hanging' | 'failed' | 'skipped' | 'late'),
    'size_bytes', 'used_bytes', 'avail_bytes' (int|None, from df), 'file_type' str|None}] of
    every mount with FSTYPE exactly ocfs2; more (bool: over 64, the list is cut)."""
    lines, bad = _body(sec, parse_mounts.defaults)
    if bad:
        return bad
    mounts, cur, more, count = [], None, False, None
    for line in lines:
        if line.startswith('mount '):
            parts = line.split(' ')
            if len(parts) != 5 or not _MAJMIN.match(parts[3]) or len(parts[1]) > 4096:
                raise _Odd('mount line')
            target = unescape(parts[1])
            if not target.startswith('/'):
                raise _Odd('mount target')
            cur = {'target': target, 'target_raw': parts[1], 'source': unescape(parts[2])[:4096],
                   'maj_min': parts[3], 'options': mount_options(parts[4][:4096]), 'check': None,
                   'size_bytes': None, 'used_bytes': None, 'avail_bytes': None, 'file_type': None,
                   '_out': []}
            mounts.append(cur)
            continue
        if line == 'more':
            more = True
            continue
        if line.startswith('mounts '):
            count = _int(line[7:])
            continue
        if cur is None or cur['check'] is not None:
            raise _Odd(line[:20])
        if line.startswith('check | '):
            if len(cur['_out']) >= 8:
                raise _Odd('check output')
            cur['_out'].append(line[8:])
        elif line in ('check skipped', 'check late', 'check hanging', 'check noend', 'check cut'):
            cur['check'] = {'check skipped': 'skipped', 'check late': 'late', 'check hanging': 'hanging',
                            'check noend': 'failed', 'check cut': 'failed'}[line]
        elif re.match(r'^check rc [0-9]{1,3}\Z', line):
            _settle_mount(cur, int(line[9:]))
        else:
            raise _Odd(line[:20])
    # the count is the script's own: with 'more' it counted the one it stopped at
    if count is None or count != len(mounts) + (1 if more else 0):
        raise _Odd('the mount list did not end')
    for m in mounts:
        m.pop('_out', None)
        if m['check'] is None:
            raise _Odd('a mount without its check')
    return _blank('ok', mounts=mounts, more=more)


def _settle_mount(cur, rc):
    out = [ln for ln in cur['_out'] if ln.strip()]
    if rc != 0 or not out:
        cur['check'] = 'failed'
        return
    cur['file_type'] = out[0].strip()[:32]
    nums = out[-1].split()
    if cur['file_type'] != 'directory' or len(nums) != 3 or not all(_INT.match(n) for n in nums):
        cur['check'] = 'failed'
        return
    cur['size_bytes'], cur['used_bytes'], cur['avail_bytes'] = (int(n) for n in nums)
    cur['check'] = 'ok'


def _fs_fields(text):
    return dict(re.findall(r'([A-Za-z]+): (\S+)', text))


@_defaults(debugfs=None, available=None, volumes={})
def parse_fs_state(sec):
    """debugfs (bool), available (bool: OCFS2 has a debugfs directory, it is loaded),
    volumes {UUID: {'device' maj:min, 'label', 'block_size', 'cluster_size',
    'recovery_nodes' [int] (nodes being recovered, [] for none), 'la_state', 'la_size_bits',
    'la_default_bits', 'la_win_moves', 'local_allocs', 'global_allocs' int|None}}."""
    lines, bad = _body(sec, parse_fs_state.defaults)
    if bad:
        return bad
    debugfs = available = None
    vols, cur = {}, None
    for line in lines:
        if line in ('debugfs 0', 'debugfs 1') and debugfs is None:
            debugfs = line.endswith('1')
        elif line in ('ocfs2 0', 'ocfs2 1') and available is None:
            available = line.endswith('1')
        elif line.startswith('fs '):
            uuid = line[3:]
            if not _UUID32.match(uuid) or uuid.upper() in vols:
                raise _Odd('volume')
            cur = vols[uuid.upper()] = {'device': None, 'label': None, 'block_size': None,
                                        'cluster_size': None, 'recovery_nodes': None, 'la_state': None,
                                        'la_size_bits': None, 'la_default_bits': None,
                                        'la_win_moves': None, 'local_allocs': None, 'global_allocs': None}
        elif line.startswith('= ') and cur is not None and ' => ' in line:
            key, _sep, rest = line[2:].partition(' => ')
            f = _fs_fields(rest)
            if key == 'Device':
                dev = f.get('Id', '').replace(',', ':')
                cur['device'] = dev if _MAJMIN.match(dev) else None
                cur['label'] = label(rest.partition('Label: ')[2])
            elif key == 'Sizes':
                cur['block_size'] = _opt_int(f.get('Block', '-'))
                cur['cluster_size'] = _opt_int(f.get('Cluster', '-'))
            elif key == 'Recovery':
                nodes = rest.partition('Nodes:')[2].strip()
                cur['recovery_nodes'] = [] if nodes in ('', 'None') else _int_list(nodes, 254)
            elif key == 'Stats':
                cur['la_win_moves'] = _opt_int(f.get('LAWinMoves', '-'))
                cur['local_allocs'] = _opt_int(f.get('LocalAllocs', '-'))
                cur['global_allocs'] = _opt_int(f.get('GlobalAllocs', '-'))
            elif key == 'LocalAlloc':
                cur['la_state'] = _opt_int(f.get('State', '-'))
                cur['la_size_bits'] = _opt_int(f.get('Size', '-'))
                cur['la_default_bits'] = _opt_int(f.get('Default', '-'))
        else:
            raise _Odd(line[:20])
    if debugfs is None or available is None:
        raise _Odd('a line is missing')
    return _blank('ok', debugfs=debugfs, available=available, volumes=vols)


@_defaults(sessions=[])
def parse_iscsi(sec):
    """sessions [{'target' IQN, 'portal' str, 'iface' str, 'sid' int, 'session_state' str}]
    from `iscsiadm -m session -P 1`; [] when iscsiadm says there is none."""
    lines, bad = _body(sec, parse_iscsi.defaults)
    if bad:
        return bad
    if [ln.strip() for ln in lines] == ['none']:
        return _blank('ok', sessions=[])
    sessions, target, portal, cur = [], None, None, None
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith('*') or line == 'Interface:':
            continue
        if raw.startswith('Target: '):
            t = line[8:].split(' ')[0]
            if not _IQN.match(t):
                raise _Odd('target')
            target, portal, cur = t, None, None
            continue
        key, sep, val = line.partition(': ')
        if not sep:
            continue
        if key == 'Current Portal':
            portal = val.strip()[:80]
        elif key == 'Iface Name':
            if target is None:
                raise _Odd('a session without its target')
            cur = {'target': target, 'portal': portal, 'iface': val.strip()[:64], 'sid': None,
                   'session_state': None}
            sessions.append(cur)
        elif key == 'SID' and cur is not None:
            cur['sid'] = _int(val.strip())
        elif key == 'iSCSI Session State' and cur is not None:
            cur['session_state'] = val.strip()[:32]
    if any(s['sid'] is None for s in sessions):
        raise _Odd('a session without its SID')
    return _blank('ok', sessions=sessions)


@_defaults(sessions={}, iface_dirs={}, ifaces={})
def parse_iscsi_sys(sec):
    """sessions {'sessionN': {'recovery_tmo' int|None, 'state', 'iface', 'target' str|None,
    'devices' [sdX]}}, iface_dirs {path: bool}, ifaces {path: [file names]} (anything but
    'default' there is an iSCSI interface record of its own)."""
    lines, bad = _body(sec, parse_iscsi_sys.defaults)
    if bad:
        return bad
    sessions, dirs, ifaces = {}, {}, {}
    for line in lines:
        parts = line.split(' ')
        if parts[0] == 'session' and len(parts) == 6 and _SID.match(parts[1]):
            sessions[parts[1]] = {'recovery_tmo': _opt_int(parts[2], 0, 10 ** 6),
                                  'state': None if parts[3] == '-' else parts[3][:32],
                                  'iface': None if parts[4] == '-' else parts[4][:64],
                                  'target': parts[5] if _IQN.match(parts[5]) else None,
                                  'devices': []}
        elif parts[0] == 'dev' and len(parts) == 3 and parts[1] in sessions and _BLK.match(parts[2]):
            sessions[parts[1]]['devices'].append(parts[2])
        elif parts[0] == 'ifacedir' and len(parts) == 3 and parts[2] in '01':
            dirs[parts[1]] = parts[2] == '1'
            ifaces.setdefault(parts[1], [])
        elif parts[0] == 'iface' and len(parts) == 3 and dirs.get(parts[1]):
            ifaces[parts[1]].append(parts[2][:128])
        else:
            raise _Odd(parts[0][:20])
    if len(dirs) != 2:
        raise _Odd('the interface directories are missing')
    return _blank('ok', sessions=sessions, iface_dirs=dirs, ifaces=ifaces)


def _tmo(text):
    if text in ('off', '-'):
        return None
    # multipath writes dev_loss_tmo "infinity" as 2147483647
    return _int(text, 0, 2 ** 31)


@_defaults(available=None, rports={})
def parse_fc(sec):
    """available (bool, the FC transport class is loaded), rports {name: {'port_state',
    'fast_io_fail_tmo' int|None ('off'), 'dev_loss_tmo' int|None, 'devices' [sdX]}}."""
    lines, bad = _body(sec, parse_fc.defaults)
    if bad:
        return bad
    available, rports = None, {}
    for line in lines:
        parts = line.split(' ')
        if parts[0] == 'fc' and len(parts) == 2 and parts[1] in '01' and available is None:
            available = parts[1] == '1'
        elif parts[0] == 'rport' and len(parts) == 5 and _RPORT.match(parts[1]):
            rports[parts[1]] = {'port_state': parts[2].replace('?', ' ')[:32],
                                'fast_io_fail_tmo': _tmo(parts[3]), 'dev_loss_tmo': _tmo(parts[4]),
                                'devices': []}
        elif parts[0] == 'dev' and len(parts) == 3 and parts[1] in rports and _BLK.match(parts[2]):
            rports[parts[1]]['devices'].append(parts[2])
        else:
            raise _Odd(parts[0][:20])
    if available is None:
        raise _Odd('a line is missing')
    return _blank('ok', available=available, rports=rports)


def parse_multipath(sec):
    """What the multipath status reads of a node, through the same functions: installed,
    package_installed, running, config_exists, conf_d, managed_by_pve (True / False / None
    when it cannot be told), and when running the devices of multipath_parse.devices()
    ({'name', 'wwid', 'dm_device', 'active_paths', 'total_paths', 'paths', 'size_bytes',
    'status', ...})."""
    defaults = {'installed': None, 'package_installed': None, 'running': None, 'config_exists': None,
                'conf_d': [], 'managed_by_pve': None, 'devices': []}
    if sec is None or sec['state'] != 'ok':
        return _blank('unknown', _why(sec), **defaults)
    try:
        fields, sections = multipath_parse.parse('\n'.join(sec['lines']))
        st = multipath_parse.state(fields)
    except ValueError as e:
        return _blank('unknown', f'the multipath state could not be read ({e})', **defaults)
    out = _blank('ok', **defaults)
    for k in ('installed', 'package_installed', 'running', 'config_exists', 'conf_d', 'managed_by_pve'):
        out[k] = st[k]
    if st['running']:
        devices, _totals, problem = multipath_parse.devices(sections)
        if problem:
            return _blank('unknown', problem, **defaults)
        out['devices'] = devices
    return out


def _queueing(text):
    """(kind, checks) of a %Q value: ('retry', N), ('queue', None), ('fail', 0),
    ('counting', None) while all paths are down and it counts down, ('undef', 0)."""
    t = text.strip()
    m = re.match(r'^([0-9]{1,6}) chk\Z', t)
    if m:
        return 'retry', int(m.group(1))
    if re.match(r'^[0-9]{1,6} sec\Z', t):
        return 'counting', None
    return {'on': ('queue', None), 'off': ('fail', 0), '-': ('undef', 0)}.get(t, (None, None))


@_defaults(running=None, queueing={}, config={}, pve_wwids=[])
def parse_mp_extra(sec):
    """running (bool), queueing {wwid: {'kind', 'checks'}} (see _queueing), config
    {'defaults': {key: str}, 'overrides': {key: str}} (quotes taken off), pve_wwids [wwid]
    (what Proxmox VE's own multipath files let through, as far as they could be read)."""
    lines, bad = _body(sec, parse_mp_extra.defaults)
    if bad:
        return bad
    running, q, cfg, pve, rcs = None, {}, {'defaults': {}, 'overrides': {}}, [], {}
    for line in lines:
        if line in ('running 0', 'running 1') and running is None:
            running = line.endswith('1')
            continue
        if line == 'q ok':
            continue           # multipathd's answer for a list with nothing in it
        if line.startswith('q '):
            wwid, _sp, rest = line[2:].partition(' ')
            kind, checks = _queueing(rest)
            if not _WWID.match(wwid) or kind is None:
                raise _Odd('queueing')
            q[wwid] = {'kind': kind, 'checks': checks}
            continue
        m = re.match(r'^(q_rc|cfg_rc) ([0-9]{1,3})\Z', line)
        if m:
            rcs[m.group(1)] = int(m.group(2))
            continue
        parts = line.split(' ')
        if parts[0] == 'cfg' and len(parts) == 4 and parts[1] in cfg and re.match(r'^[a-z_]{1,40}\Z', parts[2]):
            cfg[parts[1]][parts[2]] = parts[3].strip('"')[:64]
        elif parts[0] == 'pvewwid' and len(parts) == 2 and _WWID.match(parts[1]):
            pve.append(parts[1])
        else:
            raise _Odd(parts[0][:20])
    if running is None:
        raise _Odd('a line is missing')
    if running and (rcs.get('q_rc') != 0 or rcs.get('cfg_rc') != 0):
        raise _Odd('multipathd did not answer')
    return _blank('ok', running=running, queueing=q, config=cfg, pve_wwids=sorted(set(pve)))


@_defaults(maps={}, mounted=[], swaps=[])
def parse_blockdev(sec):
    """maps {wwid: {'dm' dm-N, 'maj_min', 'size_bytes' int|None, 'discard_max_bytes' int|None,
    'holders' [name], 'slaves' [{'name', 'state', 'provisioning_mode', 'vendor', 'model',
    'serial'}]}} of every multipath map, read from sysfs; mounted [maj:min] of every mount;
    swaps [device]."""
    lines, bad = _body(sec, parse_blockdev.defaults)
    if bad:
        return bad
    maps, by_dm, mounted, swaps, done = {}, {}, set(), [], False
    for line in lines:
        if done:
            raise _Odd('after the end')
        parts = line.split(' ')
        kind = parts[0]
        if kind == 'map' and len(parts) == 6:
            dm, wwid = parts[1], parts[2]
            if not _DM.match(dm) or not _WWID.match(wwid) or wwid in maps:
                raise _Odd('map')
            sz = _opt_int(parts[4])
            maps[wwid] = by_dm[dm] = {
                'dm': dm, 'wwid': wwid, 'maj_min': parts[3] if _MAJMIN.match(parts[3]) else None,
                'size_bytes': sz * 512 if sz is not None else None,
                'discard_max_bytes': _opt_int(parts[5]), 'holders': [], 'slaves': []}
        elif kind == 'holder' and len(parts) == 3 and parts[1] in by_dm:
            by_dm[parts[1]]['holders'].append(parts[2][:64])
        elif kind == 'slave' and len(parts) == 5 and parts[1] in by_dm and _BLK.match(parts[2]):
            by_dm[parts[1]]['slaves'].append({
                'name': parts[2], 'state': None if parts[3] == '-' else parts[3][:32],
                'provisioning_mode': None if parts[4] == '-' else parts[4][:32],
                'vendor': None, 'model': None, 'serial': None})
        elif kind in ('vendor', 'model', 'serial') and len(parts) >= 4 and parts[1] in by_dm:
            slave = next((s for s in by_dm[parts[1]]['slaves'] if s['name'] == parts[2]), None)
            if slave is None:
                raise _Odd(kind)
            val = ' '.join(parts[3:]).strip()
            slave[kind] = None if val in ('', '-') else val[:64]
        elif kind == 'mnt' and len(parts) == 2:
            if _MAJMIN.match(parts[1]):
                mounted.add(parts[1])
        elif kind == 'swap' and len(parts) == 2:
            swaps.append(parts[1][:256])
        elif line == 'done':
            done = True
        else:
            raise _Odd(kind[:20])
    if not done:
        raise _Odd('the list did not end')
    return _blank('ok', maps=maps, mounted=sorted(mounted), swaps=swaps)


@_defaults(lines=[], counts={}, last={})
def parse_kmsg(sec):
    """lines [str] (the filtered kernel messages, oldest first, at most 300), counts {kind:
    int} and last {kind: line} for every kind of KMSG_KINDS."""
    lines, bad = _body(sec, parse_kmsg.defaults)
    if bad:
        return bad
    if not lines or not re.match(r'^~~klog 0\Z', lines[-1]):
        raise _Odd('the kernel log could not be read')
    kept = [ln for ln in lines[:-1] if ln.strip()]
    counts = {k: 0 for k, _p in KMSG_KINDS}
    last = {}
    for ln in kept:
        for kind, pat in KMSG_KINDS:
            if pat.search(ln):
                counts[kind] += 1
                last[kind] = ln[:400]
                break
    return _blank('ok', lines=kept, counts=counts, last=last)


@_defaults(enabled=None, running=None, status=None)
def parse_fw_status(sec):
    """enabled, running (bool) and status (the raw word pair) of `pve-firewall status`."""
    lines, bad = _body(sec, parse_fw_status.defaults)
    if bad:
        return bad
    for line in lines:
        m = re.match(r'^Status: ([a-z]+)(?:/([a-z]+))?\s*\Z', line.strip())
        if m:
            return _blank('ok', enabled=m.group(1) == 'enabled',
                          running=(m.group(2) or m.group(1)) == 'running', status=m.group(0)[8:40])
    raise _Odd('no status line')


def parse_fw_text(text):
    """{'options': {key: value}, 'ipsets': {name: [cidr]}, 'rules': [{'enabled' bool, 'dir',
    'action', 'source', 'proto', 'dport', 'text'}]} of a PVE firewall file."""
    out = {'options': {}, 'ipsets': {}, 'rules': []}
    sect, name = None, None
    for raw in text.split('\n'):
        line = raw.split('#', 1)[0].strip()
        if not line:
            continue
        m = re.match(r'^\[([A-Za-z]+)(?:\s+([A-Za-z0-9_.:/-]{1,64}))?\]\Z', line)
        if m:
            sect, name = m.group(1).upper(), m.group(2)
            if sect == 'IPSET' and name:
                out['ipsets'].setdefault(name.lower(), [])
            continue
        if sect == 'OPTIONS':
            k, sep, v = line.partition(':')
            if sep:
                out['options'][k.strip()[:40]] = v.strip()[:80]
        elif sect == 'IPSET' and name:
            entry = line.lstrip('!').split()[0]
            out['ipsets'][name.lower()].append(entry[:64])
        elif sect == 'RULES':
            enabled = not line.startswith('|')
            tokens = line.lstrip('|').split()
            rule = {'enabled': enabled, 'dir': tokens[0] if tokens else None,
                    'action': tokens[1] if len(tokens) > 1 else None,
                    'source': None, 'proto': None, 'dport': None, 'text': line[:200]}
            for i, t in enumerate(tokens[:-1]):
                if t in ('-source', '-p', '-dport'):
                    rule[{'-source': 'source', '-p': 'proto', '-dport': 'dport'}[t]] = tokens[i + 1][:128]
            out['rules'].append(rule)
    return out


def _pmx_file(sec, name):
    defaults = {'present': None, 'text': '', 'parsed': None}
    lines, bad = _body(sec, defaults)
    if bad:
        return bad
    if not lines or lines[0] not in ('present', 'absent', 'unreadable'):
        return _blank('unknown', f'the {name} section could not be read', **defaults)
    if lines[0] == 'unreadable':
        return _blank('unknown', '/etc/pve is not mounted on the node', **defaults)
    if lines[0] == 'absent':
        return _blank('ok', present=False, text='', parsed=parse_fw_text(''))
    text = '\n'.join(lines[1:])
    return _blank('ok', present=True, text=text, parsed=parse_fw_text(text))


def parse_cluster_fw(sec):
    """present (bool), text, parsed (parse_fw_text) of /etc/pve/firewall/cluster.fw."""
    return _pmx_file(sec, 'cluster firewall')


def parse_host_fw(sec):
    """present (bool), text, parsed (parse_fw_text) of the node's host.fw."""
    return _pmx_file(sec, 'host firewall')


@_defaults(addrs={}, ifaces={}, listen_7777=None)
def parse_net(sec):
    """addrs {IPv4: interface}, ifaces {name: {'kind' bond|bridge|vlan|phys|other, 'lower'
    [names]}}, listen_7777 (int: listening sockets on TCP 7777, None when ss is missing)."""
    lines, bad = _body(sec, parse_net.defaults)
    if bad:
        return bad
    addrs, ifaces, listen, addr_rc = {}, {}, None, None
    for line in lines:
        parts = line.split(' ')
        if parts[0] == 'addr' and len(parts) == 3:
            ip = parts[2].split('/')[0]
            addrs[_ipv4(ip)] = parts[1][:32]
        elif parts[0] == 'addr_rc' and len(parts) == 2:
            addr_rc = _int(parts[1])
        elif parts[0] == 'if' and len(parts) >= 3 and parts[2] in ('bond', 'bridge', 'vlan', 'phys', 'other'):
            ifaces[parts[1][:32]] = {'kind': parts[2], 'lower': [p[:32] for p in parts[3:] if p][:64]}
        elif parts[0] == 'listen7777' and len(parts) == 2:
            listen = None if parts[1] == '-' else _int(parts[1])
        else:
            raise _Odd(parts[0][:20])
    if addr_rc != 0:
        raise _Odd('the addresses could not be listed')
    return _blank('ok', addrs=addrs, ifaces=ifaces, listen_7777=listen)


@_defaults(files={})
def parse_pp_conf(sec):
    """files {name: {KEY: value}} of /etc/pegaprox/ocfs2/*.conf ({} when the directory is not
    there)."""
    lines, bad = _body(sec, parse_pp_conf.defaults)
    if bad:
        return bad
    if not lines or lines[0] not in ('dir 0', 'dir 1'):
        raise _Odd('first line')
    files, cur = {}, None
    for line in lines[1:]:
        if line.startswith('file '):
            cur = files.setdefault(line[5:][:64], {})
        elif line.startswith('kv ') and cur is not None:
            k, _sep, v = line[3:].partition('=')
            if _KEY.match(k):
                cur[k] = v.strip()[:512]
        else:
            raise _Odd(line[:20])
    return _blank('ok', files=files)


def _bnd_lines(lines, tag):
    """(output lines, outcome) of one bounded command: outcome 'ok' with its exit code, or
    'hanging' / 'failed'. The lines keep their spacing."""
    pre = tag + ' | '
    out = []
    for line in lines:
        if line.startswith(pre):
            out.append(line[len(pre):])
        elif re.match(rf'^{re.escape(tag)} rc [0-9]{{1,3}}\Z', line):
            return out, ('rc', int(line.rsplit(' ', 1)[1]))
        elif line == f'{tag} hanging':
            return out, ('hanging', None)
        elif line in (f'{tag} noend', f'{tag} cut'):
            return out, ('failed', None)
        else:
            raise _Odd(line[:20])
    return out, ('failed', None)


def parse_wipefs_lines(out):
    """[{'device', 'offset', 'type'}] of `wipefs -n` (its default table)."""
    rows = []
    for line in out:
        if not line.strip() or line.startswith('DEVICE'):
            continue
        parts = line.split()
        if len(parts) < 3 or not _HEX.match(parts[1]):
            raise _Odd('wipefs line')
        rows.append({'device': parts[0][:64], 'offset': parts[1], 'type': parts[2][:32]})
    return rows


def parse_blkid_lines(out):
    """{KEY: value} of `blkid -p -o export`."""
    vals = {}
    for line in out:
        if not line.strip():
            continue
        k, sep, v = line.partition('=')
        if not sep or not re.match(r'^[A-Z_]{1,32}\Z', k):
            raise _Odd('blkid line')
        vals[k] = v[:256]
    return vals


@_defaults(maps={}, late=[])
def parse_signatures(sec):
    """maps {dm-N: {'wipefs': {'state' ok|hanging|failed, 'rows' [...]}, 'blkid': {'state'
    ok|hanging|failed, 'values' {KEY: value}}}}; late [dm-N] that were not read before the
    section's own deadline. blkid's "nothing found" (exit code 2) is ok with no values."""
    lines, bad = _body(sec, parse_signatures.defaults)
    if bad:
        return bad
    maps, late, cur, buf, done = {}, [], None, [], False

    def close():
        if cur is None:
            return
        w = [ln for ln in buf if ln.startswith('wipefs ')]
        b = [ln for ln in buf if ln.startswith('blkid ')]
        if len(w) + len(b) != len(buf):
            raise _Odd('signature lines')
        wl, wo = _bnd_lines(w, 'wipefs')
        bl, bo = _bnd_lines(b, 'blkid')
        res = {}
        if wo[0] == 'rc' and wo[1] == 0:
            res['wipefs'] = {'state': 'ok', 'rows': parse_wipefs_lines(wl)}
        else:
            res['wipefs'] = {'state': 'hanging' if wo[0] == 'hanging' else 'failed', 'rows': []}
        if bo[0] == 'rc' and bo[1] in (0, 2):
            res['blkid'] = {'state': 'ok', 'values': parse_blkid_lines(bl) if bo[1] == 0 else {}}
        else:
            res['blkid'] = {'state': 'hanging' if bo[0] == 'hanging' else 'failed', 'values': {}}
        maps[cur] = res

    for line in lines:
        if done:
            raise _Odd('after the end')
        if line.startswith('dev '):
            close()
            cur, buf = line[4:], []
            if not _DM.match(cur) or cur in maps:
                raise _Odd('device')
        elif line.startswith('late '):
            close()
            cur, buf = None, []
            if _DM.match(line[5:]):
                late.append(line[5:])
        elif line == 'done':
            close()
            cur, done = None, True
        elif cur is not None:
            buf.append(line)
        else:
            raise _Odd(line[:20])
    if not done:
        raise _Odd('the list did not end')
    return _blank('ok', maps=maps, late=late)


@_defaults(pvs=[])
def parse_pvs(sec):
    """pvs [{'dev' kernel name (dm-N, sdX) or the /dev/mapper name, 'vg' str|None}] of `pvs`."""
    lines, bad = _body(sec, parse_pvs.defaults)
    if bad:
        return bad
    out, outcome = _bnd_lines(lines, 'pvs')
    if outcome != ('rc', 0):
        return _blank('unknown', 'pvs did not answer' if outcome[0] != 'hanging' else 'pvs hangs', pvs=[])
    pvs = []
    for line in out:
        if not line.strip():
            continue
        parts = line.split(' ')
        # a PV under a /dev/mapper name that did not resolve keeps that name (a WWID)
        if parts[0] != 'pv' or len(parts) != 3 or not _WWID.match(parts[1]):
            raise _Odd('pv line')
        pvs.append({'dev': parts[1], 'vg': None if parts[2] == '-' else parts[2][:128]})
    return _blank('ok', pvs=pvs)


def parse_mounted_ocfs2_lines(out):
    """[{'device', 'stack', 'cluster' str|None, 'global' bool, 'uuid' (32 hex, upper),
    'label'}] of `mounted.ocfs2 -d`, read by the columns of its header line: the F column is
    empty for a volume without global heartbeat."""
    rows, cols = [], None
    for line in out:
        if not line.strip():
            continue
        if line.startswith('Device'):
            idx = [line.find(h) for h in ('Stack', 'Cluster', 'F ', 'UUID', 'Label')]
            if min(idx) < 0 or idx != sorted(idx):
                raise _Odd('header')
            cols = idx
            continue
        if cols is None:
            raise _Odd('no header')
        s, c, f, u, lab = cols
        uuid = line[u:lab].strip()
        if not _UUID32.match(uuid):
            raise _Odd('uuid')
        cluster = line[c:f].strip()
        rows.append({'device': line[:s].strip()[:256], 'stack': line[s:c].strip()[:16],
                     'cluster': cluster if _CLUSTER.match(cluster) else None,
                     'global': line[f:u].strip() == 'G', 'uuid': uuid.upper(),
                     'label': label(line[lab:])})
    return rows


@_defaults(rows=[])
def parse_ocfs2_devs(sec):
    """rows: see parse_mounted_ocfs2_lines. One OCFS2 shows once per path and once for its
    map; grouping by WWID is the caller's."""
    lines, bad = _body(sec, parse_ocfs2_devs.defaults)
    if bad:
        return bad
    out, outcome = _bnd_lines(lines, 'scan')
    if outcome != ('rc', 0):
        return _blank('unknown', 'mounted.ocfs2 hangs' if outcome[0] == 'hanging' else
                      'mounted.ocfs2 did not answer', rows=[])
    return _blank('ok', rows=parse_mounted_ocfs2_lines(out))


PARSERS = {
    'host': parse_host, 'packages': parse_packages, 'modules': parse_modules,
    'cluster_conf': parse_cluster_conf, 'o2cb_conf': parse_o2cb_conf, 'configfs': parse_configfs,
    'o2hb': parse_o2hb, 'units': parse_units, 'mounts': parse_mounts, 'fs_state': parse_fs_state,
    'iscsi': parse_iscsi, 'iscsi_sys': parse_iscsi_sys, 'fc': parse_fc, 'multipath': parse_multipath,
    'mp_extra': parse_mp_extra, 'blockdev': parse_blockdev, 'kmsg': parse_kmsg,
    'fw_status': parse_fw_status, 'cluster_fw': parse_cluster_fw, 'host_fw': parse_host_fw,
    'net': parse_net, 'pp_conf': parse_pp_conf, 'signatures': parse_signatures, 'pvs': parse_pvs,
    'ocfs2_devs': parse_ocfs2_devs,
}


def unreadable(error, full=False, node=None):
    """A probe result for a node that gave no usable answer: every section unknown."""
    out = {'node': node, 'readable': False, 'error': error, 'full': full}
    for name in (FULL_SECTIONS if full else HEALTH_SECTIONS):
        out[name] = PARSERS[name](None)
        out[name]['error'] = error
    return out


def parse_probe(out, full=False, node=None):
    """The probe result of one answer: {'node', 'readable' bool, 'error' str|None, 'full' bool,
    <section>: <its parse function's dict>} for every section of the variant. A section the
    answer lacks is unknown; one it has that this version does not know is left out."""
    sections, error = split_answer(out)
    if error:
        return unreadable(error, full, node)
    res = {'node': node, 'readable': True, 'error': None, 'full': full}
    for name in (FULL_SECTIONS if full else HEALTH_SECTIONS):
        res[name] = PARSERS[name](sections.get(name))
    return res


# ---------------------------------------------------------------------------
# running it
# ---------------------------------------------------------------------------

def run_probe(shell, full=False):
    """The parsed probe of the node behind `shell` (a NodeShell or anything with its run()).
    An exit that is not 0, the deadline or a broken login is an unreadable result."""
    script, timeout, limit = ((FULL_SCRIPT, FULL_TIMEOUT, FULL_OUT_MAX) if full else
                              (HEALTH_SCRIPT, HEALTH_TIMEOUT, HEALTH_OUT_MAX))
    node = getattr(shell, 'node', None)
    try:
        rc, out, err = shell.run(script, timeout=timeout, limit=limit)
    except Exception as e:
        return unreadable(f'the probe could not run ({type(e).__name__})', full, node)
    if rc == 124:
        return unreadable(f'the probe did not finish within {timeout} s', full, node)
    if rc != 0:
        said = nodejobs.short(err, 200)
        return unreadable(f'the probe failed (exit code {rc}){": " + said if said else ""}', full, node)
    return parse_probe(out, full, node)


def probe_node(mgr, node, full=False, opener=None):
    """Log in to `node`, run the probe once, close the login. Never raises for the node's
    sake: no login is an unreadable result with the reason."""
    opener = opener or nodejobs.open_shell
    try:
        shell = opener(mgr, node)
    except nodejobs.NodeError as e:
        return unreadable(str(e), full, node)
    except Exception as e:
        return unreadable(f'node {node}: {type(e).__name__}', full, node)
    if shell is None:
        return unreadable(f'node {node}: no SSH login', full, node)
    try:
        res = run_probe(shell, full)
        res['node'] = node
        return res
    finally:
        shell.close()


def domain_deadline(count, full=False):
    """Seconds a run over `count` nodes may take with nodejobs.per_node: logins and probes,
    FANOUT at a time."""
    return nodejobs.budget(count, LOGIN_TIMEOUT + (FULL_TIMEOUT if full else HEALTH_TIMEOUT))


def probe_nodes(mgr, nodes, full=False, opener=None):
    """{node: probe result} of every one of `nodes`, one login each, FANOUT at a time, all
    within domain_deadline(). A node that gave no answer in that time is unreadable, never
    left out: a missing key would read as a node with nothing to report."""
    from pegaprox.utils.concurrent import run_per_node
    nodes = sorted(set(nodes or ()))
    if not nodes:
        return {}
    deadline = domain_deadline(len(nodes), full)
    got = run_per_node({n: (lambda n: probe_node(mgr, n, full, opener)) for n in nodes},
                       max_concurrent=nodejobs.FANOUT, timeout=deadline, whole=True)
    out = {}
    for n in nodes:
        r = got.get(n)
        out[n] = r if isinstance(r, dict) and 'readable' in r else \
            unreadable(f'node {n}: no answer within {deadline} s', full, n)
    return out


# ---------------------------------------------------------------------------
# the deep check of one LUN
# ---------------------------------------------------------------------------

DEEP_SAMPLES = 256
EDGE_BYTES = 16 * 1024 * 1024
SAMPLE_BYTES = 1024 * 1024
# a multipath WWID as scsi_id builds it: hex for NAA and EUI, letters and '_' for T10 ids
DEEP_WWID = re.compile(r'^[0-9A-Za-z_.:-]{4,96}\Z')

# The WWID comes on stdin, is checked here once more and only ever compared to the
# dm uuid in sysfs: the device is named by its kernel name, dm-N. Reads only, with
# O_DIRECT so the page cache of this node cannot answer for the array.
_DEEP_FUNCS = r'''_zero() {
  local r rc
  r=$(set -o pipefail
      dd if="/dev/$PP_DM" bs=1M iflag=direct,skip_bytes,count_bytes skip="$1" count="$2" status=none 2>/dev/null |
        perl -e 'binmode STDIN; my ($n, $z) = (0, 0); while (my $r = sysread(STDIN, my $b, 1 << 20)) { $n += $r; $z += ($b =~ tr/\0//c) } print "$n $z\n"')
  rc=$?
  printf 'at %s %s %s\n' "$1" "${r:-- -}" "$rc"
}
_edges() {
  _zero 0 16777216
  _zero $(($1 - 16777216)) 16777216
}
_samples() {
  local i off
  for i in $(seq 0 255); do
    off=$(( ($1 - 1048576) * i / 255 ))
    off=$(( off / 1048576 * 1048576 ))
    _zero "$off" 1048576
  done
}
_map() {
  local b
  [ -n "$PP_DM" ] || { echo none; return 0; }
  printf 'dm %s\n' "$PP_DM"
  printf 'size %s\n' "$(blockdev --getsize64 "/dev/$PP_DM" 2>/dev/null || echo -)"
  printf 'ss %s\n' "$(blockdev --getss "/dev/$PP_DM" 2>/dev/null || echo -)"
  for b in /sys/block/"$PP_DM"/holders/*; do
    [ -e "$b" ] || continue
    b=${b##*/}; printf 'holder %s\n' "${b//[![:graph:]]/?}"
  done
}
_deep_edges() {
  [ -n "$PP_DM" ] && [ -n "$PP_SIZE" ] || { echo skipped; return 0; }
  _bnd edges 30 _edges "$PP_SIZE"
}
_deep_samples() {
  [ -n "$PP_DM" ] && [ -n "$PP_SIZE" ] || { echo skipped; return 0; }
  _bnd samples 15 _samples "$PP_SIZE"
}
_deep_pr() {
  command -v sg_persist >/dev/null 2>&1 || return 69
  [ -n "$PP_DM" ] || { echo skipped; return 0; }
  _bnd keys 15 sg_persist -n -i -k "/dev/$PP_DM"
  _bnd resv 15 sg_persist -n -i -r "/dev/$PP_DM"
}
_deep_sig() {
  command -v wipefs >/dev/null 2>&1 && command -v blkid >/dev/null 2>&1 || return 69
  [ -n "$PP_DM" ] || { echo skipped; return 0; }
  _bnd wipefs 10 wipefs -n -- "/dev/$PP_DM"
  _bnd blkid 10 blkid -p -o export -- "/dev/$PP_DM"
}
'''

_DEEP_MAIN = r'''PP_WWID=
IFS= read -r PP_WWID || true
case $PP_WWID in
  *[!0-9A-Za-z_.:-]*|'') echo "~~bad-wwid"; exit 3 ;;
esac
[ ${#PP_WWID} -ge 4 ] && [ ${#PP_WWID} -le 96 ] || { echo "~~bad-wwid"; exit 3; }
PP_DM=
for b in /sys/block/dm-*; do
  _v "$b/dm/uuid"
  if [ "$v" = "mpath-$PP_WWID" ]; then PP_DM=${b##*/}; break; fi
done
case $PP_DM in dm-[0-9]*|'') ;; *) PP_DM= ;; esac
PP_SIZE=
if [ -n "$PP_DM" ]; then
  PP_SIZE=$(timeout 10 blockdev --getsize64 "/dev/$PP_DM" 2>/dev/null)
  case $PP_SIZE in ''|*[!0-9]*) PP_SIZE= ;; esac
  # under 32 MiB the edges overlap and the samples mean nothing
  [ -n "$PP_SIZE" ] && [ "$PP_SIZE" -lt 33554432 ] && PP_SIZE=
fi
export PP_WWID PP_DM PP_SIZE
'''

_DEEP_SECTIONS = (
    ('map', 20, 8192, '_map'),
    ('edges', 40, 16384, '_deep_edges'),
    ('samples', 120, 65536, '_deep_samples'),
    ('pr', 40, 32768, '_deep_pr'),
    ('sig', 30, 32768, '_deep_sig'),
)


def _deep_script():
    names = _functions(_FRAME) + _functions(_DEEP_FUNCS)
    body = [_FRAME, _DEEP_FUNCS, _DEEP_MAIN,
            'export -f ' + ' '.join(n for n in names if n not in ('_cap', '_sec')),
            f"echo '{DEEP_HEADER}'"]
    for name, secs, cap, fn in _DEEP_SECTIONS:
        body.append(f'_sec {name} {secs} {cap} {fn}')
    body.append(f"echo '{DEEP_SENTINEL}'")
    return '\n'.join(body) + '\n'


DEEP_SCRIPT = _deep_script()


def _deep_blank(error, wwid=None):
    return {'readable': False, 'error': error, 'wwid': wwid, 'dm': None, 'size_bytes': None,
            'sector_size': None, 'holders': [], 'head': None, 'tail': None,
            'samples': {'count': 0, 'read': 0, 'nonzero': [], 'failed': []},
            'pr': {'state': 'unknown', 'keys': None, 'reservation': None},
            'signatures': {'state': 'unknown', 'rows': [], 'blkid': {}}}


def _zero_line(line):
    """(offset, bytes read, non-zero bytes, exit code) of one `at` line, None for a read that
    did not come back."""
    parts = line.split(' ')
    if len(parts) != 5 or parts[0] != 'at':
        raise _Odd('sample line')
    if not all(_INT.match(p) for p in (parts[1], parts[4])):
        raise _Odd('sample line')
    # '- -' is what the script prints for a read that gave nothing back
    if parts[2] == '-' and parts[3] == '-':
        return int(parts[1]), None, None, int(parts[4])
    return int(parts[1]), _int(parts[2]), _int(parts[3]), int(parts[4])


def parse_pr_keys(out):
    """[key] of `sg_persist -n -i -k`, [] for "there are NO registered reservation keys"."""
    text = '\n'.join(out)
    if re.search(r'there are NO registered reservation keys', text):
        return []
    m = re.search(r'([0-9]+) registered reservation keys? follows?:', text)
    if not m:
        raise _Odd('reservation keys')
    keys = re.findall(r'^\s*(0x[0-9a-fA-F]{1,16})\s*$', text, re.M)
    if len(keys) != int(m.group(1)):
        raise _Odd('reservation keys')
    return keys


def parse_pr_reservation(out):
    """None for "there is NO reservation held", else {'key', 'text'}."""
    text = '\n'.join(out)
    if re.search(r'there is NO reservation held', text):
        return None
    if not re.search(r'Reservation follows', text):
        raise _Odd('reservation')
    m = re.search(r'Key\s*=\s*(0x[0-9a-fA-F]{1,16})', text)
    return {'key': m.group(1) if m else None, 'text': ' '.join(text.split())[:300]}


def parse_deep(out, wwid=None):
    """The deep check of one LUN: {'readable', 'error', 'wwid', 'dm' (None: no map with this
    WWID on the node), 'size_bytes', 'sector_size', 'holders', 'head' and 'tail' ({'bytes',
    'nonzero'} or None when not read), 'samples' {'count' (asked), 'read', 'nonzero'
    [offsets], 'failed' [offsets]}, 'pr' {'state' ok|absent|unknown, 'keys' [str]|None,
    'reservation' dict|None; state 'unsupported' for a LUN without SCSI-3 PR}, 'signatures' {'state', 'rows', 'blkid'}}. Anything that did
    not come back stays None or unknown; deep_check_items() refuses on it."""
    sections, error = split_answer(out, DEEP_HEADER, DEEP_SENTINEL)
    if error:
        return _deep_blank(error, wwid)
    res = _deep_blank(None, wwid)
    res['readable'] = True
    try:
        lines, bad = _body(sections.get('map'), {})
        if bad:
            return _deep_blank(f"the map could not be read: {bad['error']}", wwid)
        for line in lines:
            parts = line.split(' ')
            if line == 'none':
                return res
            if parts[0] == 'dm' and len(parts) == 2 and _DM.match(parts[1]):
                res['dm'] = parts[1]
            elif parts[0] == 'size' and len(parts) == 2:
                res['size_bytes'] = _opt_int(parts[1])
            elif parts[0] == 'ss' and len(parts) == 2:
                res['sector_size'] = _opt_int(parts[1])
            elif parts[0] == 'holder' and len(parts) == 2:
                res['holders'].append(parts[1][:64])
            else:
                raise _Odd(parts[0][:20])
        if res['dm'] is None:
            raise _Odd('no map line')

        lines, bad = _body(sections.get('edges'), {})
        if not bad and lines != ['skipped']:
            got, outcome = _bnd_lines(lines, 'edges')
            reads = [_zero_line(ln) for ln in got if ln.strip()]
            if outcome == ('rc', 0) and len(reads) == 2:
                for key, (off, n, nz, rc) in zip(('head', 'tail'), reads):
                    if n is not None and rc == 0:
                        res[key] = {'offset': off, 'bytes': n, 'nonzero': nz}

        lines, bad = _body(sections.get('samples'), {})
        res['samples']['count'] = DEEP_SAMPLES
        if not bad and lines != ['skipped']:
            got, outcome = _bnd_lines(lines, 'samples')
            for ln in got:
                if not ln.strip():
                    continue
                off, n, nz, rc = _zero_line(ln)
                if n == SAMPLE_BYTES and rc == 0:
                    res['samples']['read'] += 1
                    if nz:
                        res['samples']['nonzero'].append(off)
                else:
                    res['samples']['failed'].append(off)

        sec = sections.get('pr')
        if sec is not None and sec['state'] == 'absent':
            res['pr'] = {'state': 'absent', 'keys': None, 'reservation': None}
        else:
            lines, bad = _body(sec, {})
            if not bad and lines != ['skipped']:
                k = [ln for ln in lines if ln.startswith('keys ')]
                r = [ln for ln in lines if ln.startswith('resv ')]
                kl, ko = _bnd_lines(k, 'keys')
                rl, ro = _bnd_lines(r, 'resv')
                # 9: the LUN does not know PERSISTENT RESERVE IN at all
                if ko == ('rc', 9) and ro == ('rc', 9):
                    res['pr'] = {'state': 'unsupported', 'keys': None, 'reservation': None}
                elif ko == ('rc', 0) and ro == ('rc', 0):
                    res['pr'] = {'state': 'ok', 'keys': parse_pr_keys(kl),
                                 'reservation': parse_pr_reservation(rl)}

        lines, bad = _body(sections.get('sig'), {})
        if not bad and lines != ['skipped']:
            w = [ln for ln in lines if ln.startswith('wipefs ')]
            b = [ln for ln in lines if ln.startswith('blkid ')]
            wl, wo = _bnd_lines(w, 'wipefs')
            bl, bo = _bnd_lines(b, 'blkid')
            if wo == ('rc', 0) and bo[0] == 'rc' and bo[1] in (0, 2):
                res['signatures'] = {'state': 'ok', 'rows': parse_wipefs_lines(wl),
                                     'blkid': parse_blkid_lines(bl) if bo[1] == 0 else {}}
    except _Odd as e:
        return _deep_blank(f'a line of the deep check could not be read ({e})', wwid)
    return res


def run_deep_check(shell, wwid):
    """The deep check of the LUN `wwid` on the node behind `shell`. The WWID goes on stdin,
    never into the script; one that does not look like a WWID is refused here already."""
    if not isinstance(wwid, str) or not DEEP_WWID.match(wwid):
        return _deep_blank('this is not a WWID', None)
    try:
        rc, out, err = shell.run(DEEP_SCRIPT, data=wwid + '\n', timeout=DEEP_TIMEOUT, limit=DEEP_OUT_MAX)
    except Exception as e:
        return _deep_blank(f'the deep check could not run ({type(e).__name__})', wwid)
    if rc == 124:
        return _deep_blank(f'the deep check did not finish within {DEEP_TIMEOUT} s', wwid)
    if rc == 3 and str(out or '').strip().endswith('~~bad-wwid'):
        return _deep_blank('the node refused the WWID', wwid)
    if rc != 0:
        return _deep_blank(f'the deep check failed (exit code {rc})', wwid)
    return parse_deep(out, wwid)


def deep_unreadable(error, wwid=None):
    """The deep check result of a node that was not asked or gave no answer."""
    return _deep_blank(error, wwid)


def deep_check_node(mgr, node, wwid, opener=None):
    """Log in to `node`, run the deep check of `wwid` once, close the login. Never raises for
    the node's sake: no login is an unreadable result with the reason."""
    opener = opener or nodejobs.open_shell
    try:
        shell = opener(mgr, node)
    except nodejobs.NodeError as e:
        return _deep_blank(str(e), wwid)
    except Exception as e:
        return _deep_blank(f'node {node}: {type(e).__name__}', wwid)
    if shell is None:
        return _deep_blank(f'node {node}: no SSH login', wwid)
    try:
        return run_deep_check(shell, wwid)
    finally:
        shell.close()


def deep_check_nodes(mgr, nodes, wwid, opener=None):
    """{node: deep check result} of every one of `nodes`, FANOUT at a time, all within one
    budget. A node that gave no answer in that time is unreadable, never left out."""
    from pegaprox.utils.concurrent import run_per_node
    nodes = sorted(set(nodes or ()))
    if not nodes:
        return {}
    deadline = nodejobs.budget(len(nodes), LOGIN_TIMEOUT + DEEP_TIMEOUT)
    got = run_per_node({n: (lambda n: deep_check_node(mgr, n, wwid, opener)) for n in nodes},
                       max_concurrent=nodejobs.FANOUT, timeout=deadline, whole=True)
    out = {}
    for n in nodes:
        r = got.get(n)
        out[n] = r if isinstance(r, dict) and 'readable' in r else \
            _deep_blank(f'node {n}: no answer within {deadline} s', wwid)
    return out
