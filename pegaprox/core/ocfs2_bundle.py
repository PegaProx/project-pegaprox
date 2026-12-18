# -*- coding: utf-8 -*-
"""The support bundle of one OCFS2 domain - MK Dec 2026

What a support case needs from every node of a domain, in one file: the o2cb, heartbeat,
DLM, multipath, iSCSI and unit state, the configuration files, the kernel and unit logs of
this boot and the kernel log of the boot before (a fence shows there), next to what PegaProx
keeps of the domain (its rows, the last status look, the jobs, the aio state, the switches
and versions, what Proxmox VE says of nodes, storages, HA and guests, and the OCFS2 lines of
the PegaProx log that name this cluster, its domain or one of its jobs and nothing of
another cluster: whoever may make the bundle of one cluster reads nothing of the others).

One read-only script per node (BUNDLE_SCRIPT, the frame of the probe), NODE_TIMEOUT each,
nodejobs.FANOUT at a time; only nodes Proxmox VE has online are logged in to. A node that
does not answer is listed as unreadable and the bundle is still made: support needs it most
when a node hangs. Each node's answer is cut at node_cap() MiB and each section at its own
cap; MANIFEST.txt says what was cut.

Secrets go twice: every section passes the sed of _red on the node, and every text passes
redact() here, which also takes out API tokens, tickets and private keys and, last, drops a
line that still reads like a password and counts it. The script never reads the PVE private
keys, the corosync key, SSH keys or the iSCSI node records with their CHAP secrets.

A bundle is a file of its own (<directory of the config database>/ocfs2-support/<id>.tar.gz,
0600), kept TTL seconds, KEEP_PER_CLUSTER per cluster and KEEP_MAX in all, in a registry of
this process only: after a restart or a failover it is gone, and sweep() deletes files no
entry names. One runs per cluster, BUNDLES_AT_ONCE per instance, PER_HOUR per cluster. It
writes nothing to the nodes, so it works with OCFS2 changes switched off and for a domain
PegaProx only discovered.
"""

import hashlib
import io
import json
import logging
import os
import re
import secrets
import tarfile
import tempfile
import threading
import time

from pegaprox.globals import cluster_managers
from pegaprox.core import ha, nodejobs, ocfs2_probe, ocfs2_state
from pegaprox.background import ocfs2_health

log = logging.getLogger(__name__)

BUNDLE_HEADER = '~~pp-ocfs2-bundle 1'
BUNDLE_SENTINEL = '~~end pp-ocfs2-bundle'
NODE_TIMEOUT = 180
TTL = 3600
KEEP_PER_CLUSTER = 3
KEEP_MAX = 10
BUNDLES_AT_ONCE = 2
PER_HOUR = 6
MIB = 1024 * 1024
GZ_MAX = 40 * MIB                 # the HA forward of a download takes 50 MiB
NODES_MAX = 32
DIR_NAME = 'ocfs2-support'
LOG_LINES = 2000
LOG_READ_MAX = 16 * MIB
BID_RE = re.compile(r'[0-9a-f]{16}')
NAME_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}')
REMOVED = '<removed>'

# the node's sed, as a pattern of this side: one line at a time, never past its end. A key is
# the run of letters, digits, _ . - right before its = or : (a closing quote and blanks
# between), and what follows it goes when the keyword sits anywhere in it: password_in,
# PVEAPIToken, sharedsecret, secretKey. A keyword in a word that is no key stays, as the
# "(passive)" of corosync's link lines; a key such as bypass goes as well, on the safe side.
# MK Dec 2026 - "pass" anywhere in a line took the link number of "(passive) best link: 0"
NODE_REDACTION = (r's/((^|[^[:alnum:]_.-])[[:alnum:]_.-]*(pass|secret|chap|token|auth\.username)[[:alnum:]_.-]*'
                  r'"?[[:space:]]*[=:][[:space:]]*).*/\1<removed>/I')
_NODE_RX = re.compile(r'((?:^|[^0-9A-Za-z_.\n-])[0-9A-Za-z_.-]*(?:pass|secret|chap|token|auth\.username)'
                      r'[0-9A-Za-z_.-]*"?[^\S\n]*[=:][^\S\n]*).*', re.I | re.M)
_SERVER_RX = (
    ('PVE API tokens', re.compile(r'PVEAPIToken=\S+', re.I)),
    ('PVE auth cookies', re.compile(r'PVEAuthCookie=\S+', re.I)),
    ('CSRF tokens', re.compile(r'CSRFPreventionToken[=:][ \t]*\S+', re.I)),
    ('tickets', re.compile(r'ticket[=:][ \t]*\S+', re.I)),
    # a key cut off by a cap has no end line: it goes to the end of the text
    ('private keys', re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)',
                                re.S)),
)
_LEAK_RX = re.compile(r'(password|secret)\s*[=:]\s*(?!<removed>)\S', re.I)

# The script never names these: the PVE private keys, the corosync key, SSH keys and the iSCSI
# node records with their CHAP secrets (tests/test_ocfs2_support_bundle_* reads the text)
NEVER_READ = ('/etc/pve/priv', '/etc/corosync/authkey', '/root/.ssh', '/etc/ssh', '/var/lib/iscsi/nodes')

# (name, seconds, bytes, function), the slow and the large last: a node that hangs loses
# the end of the list, never the whole bundle
SECTIONS = (
    ('host', 5, 8192, '_b_host'),
    ('packages', 10, 16384, '_b_packages'),
    ('files', 5, 128 * 1024, '_b_files'),
    ('configfs', 5, 128 * 1024, '_b_configfs'),
    ('o2hb', 5, 64 * 1024, '_b_o2hb'),
    ('hbwatch', 5, 64 * 1024, '_b_hbwatch'),
    ('fs_state', 5, 256 * 1024, '_b_fs_state'),
    ('mounts', 10, 64 * 1024, '_b_mounts'),
    ('units', 20, 512 * 1024, '_b_units'),
    ('multipath', 30, MIB, '_b_multipath'),
    ('iscsi', 20, 512 * 1024, '_b_iscsi'),
    ('fc', 5, 64 * 1024, '_b_fc'),
    ('block', 10, 256 * 1024, '_b_block'),
    ('stuck', 5, 64 * 1024, '_b_stuck'),
    ('net', 15, 256 * 1024, '_b_net'),
    ('firewall', 5, 128 * 1024, '_b_firewall'),
    ('ha', 10, 128 * 1024, '_b_ha'),
    ('pegaprox_node', 5, 256 * 1024, '_b_pegaprox_node'),
    ('kernel', 30, 2 * MIB, '_b_kernel'),
    ('journal', 40, 2 * MIB, '_b_journal'),
    ('locks', 40, 2 * MIB, '_b_locks'),
)

# the journal section (_b_journal): the names of the template units, the newest lines of the
# units' own and the start of the boot, each read within its seconds. Together, with the kill
# grace of a second each, they stay inside the section's 40 s
JOURNAL_NAMES_S = 4
JOURNAL_NEW_S = 20
JOURNAL_BOOT_S = 10
JOURNAL_NEW = 3000
JOURNAL_BOOT = 600
JOURNAL_UNITS_MAX = 80
# systemd's records of a unit: failed, a process that exited with an error, a restart scheduled
JOURNAL_FAILED_IDS = ('d9b373ed55a64feb8242e02dbe79a49c', '98e322203f7a4ed290d09fe03c09fe15',
                      '5eb03494b6584870a536b337290809b3')

_FUNCS = r'''# every section passes this on the node; the server takes the same out once more
_red() {
  sed -E '%%NODE_REDACTION%%'
}
_rsec() {
  local t=$2 left=$((PP_STOP - SECONDS))
  printf '~~s %s\n' "$1"
  if [ "$left" -lt "$PP_MIN" ]; then
    printf '~~e %s 75\n' "$1"
    return 0
  fi
  [ "$t" -le "$left" ] || t=$left
  timeout -k 2 "$t" bash -c "$4" 2>/dev/null </dev/null | _red | _cap "$3"
  printf '~~e %s %s\n' "$1" "${PIPESTATUS[0]}"
}
_h() { printf '== %s\n' "$*"; }
_have() { command -v "$1" >/dev/null 2>&1; }
# a file with its name first, at most $2 bytes of it; nothing for one that is not there
_f() {
  if [ ! -f "$1" ] || [ ! -r "$1" ]; then return 0; fi
  _h "$1"
  head -c "${2:-65536}" -- "$1"
  echo
}
_b_host() {
  local h
  h=$(hostname -s 2>/dev/null) || h=-
  printf 'hostname %s\n' "${h//[![:graph:]]/?}"
  uname -a 2>/dev/null
  uptime 2>/dev/null
  date -u 2>/dev/null
  sed -n 's/^PRETTY_NAME=//p' /etc/os-release 2>/dev/null
  if _have pveversion; then
    _bnd pveversion 10 pveversion -v | grep -E '^pveversion (rc|hanging|noend|cut)|^pveversion [|] (proxmox-ve|pve-manager|proxmox-kernel|pve-kernel|qemu-server|pve-qemu-kvm|libpve-storage-perl|pve-ha-manager|corosync|ocfs2-tools|multipath-tools|open-iscsi|sg3-utils)[: ]'
  fi
  return 0
}
_b_packages() {
  if _have dpkg-query; then
    dpkg-query -W -f '${Package} ${Version} ${db:Status-Abbrev}\n' ocfs2-tools multipath-tools open-iscsi sg3-utils \
      pve-manager qemu-server pve-qemu-kvm libpve-storage-perl pve-ha-manager corosync proxmox-ve 2>/dev/null
  fi
  if _have apt-mark; then
    _h 'apt-mark showhold'
    apt-mark showhold 2>/dev/null
  fi
  return 0
}
_b_files() {
  local f
  _f /etc/ocfs2/cluster.conf
  _f /etc/default/o2cb
  for f in /etc/pegaprox/ocfs2/*; do _f "$f" 16384; done
  _f /etc/systemd/system/o2cb.service.d/50-pegaprox.conf
  _f /etc/systemd/system/ocfs2.service.d/50-pegaprox.conf
  _f /etc/sysctl.d/90-pegaprox-ocfs2.conf
  _f /etc/apt/apt.conf.d/90-pegaprox-ocfs2
  _h 'the ocfs2 lines of /etc/fstab'
  grep -i ocfs2 /etc/fstab 2>/dev/null
  return 0
}
_b_configfs() {
  local f n=0
  if [ ! -d /sys/kernel/config/cluster ]; then echo 'no o2cb cluster in configfs'; return 0; fi
  while IFS= read -r f; do
    n=$((n + 1))
    if [ "$n" -gt 2000 ]; then echo 'more'; break; fi
    _v "$f"
    printf '%s %s\n' "${f#/sys/kernel/config/cluster/}" "$v"
  done < <(find /sys/kernel/config/cluster -type f 2>/dev/null | sort)
  return 0
}
_b_o2hb() {
  local f n=0
  if [ ! -d /sys/kernel/debug/o2hb ]; then echo 'no o2hb in debugfs'; return 0; fi
  while IFS= read -r f; do
    n=$((n + 1))
    if [ "$n" -gt 2000 ]; then echo 'more'; break; fi
    _t "$f"
    printf '%s %s\n' "${f#/sys/kernel/debug/o2hb/}" "$v"
  done < <(find /sys/kernel/debug/o2hb -maxdepth 2 -type f 2>/dev/null | sort)
  return 0
}
_b_hbwatch() {
  _f /run/pegaprox-ocfs2/hbwatch
  return 0
}
_b_fs_state() {
  local f
  for f in /sys/kernel/debug/ocfs2/*/fs_state; do _f "$f" 65536; done
  return 0
}
_b_mounts() {
  if _have findmnt; then findmnt -rn -t ocfs2 -o TARGET,SOURCE,MAJ:MIN,OPTIONS 2>/dev/null; fi
  if _have df; then
    _h df
    _bnd df 5 df -B1 -t ocfs2
  fi
  return 0
}
_b_units() {
  local u
  _have systemctl || return 69
  for u in o2cb.service ocfs2.service pegaprox-ocfs2-san.service pegaprox-ocfs2-gate.service \
      pegaprox-ocfs2-retry.timer pegaprox-ocfs2-retry.service pegaprox-ocfs2-hbwatch.service \
      pegaprox-ocfs2-jfence.service pegaprox-ocfs2-trim.timer pegaprox-ocfs2-trim.service pegaprox-ocfs2-vmlock.timer \
      pegaprox-ocfs2-vmlock.service multipathd.service iscsid.service open-iscsi.service pve-ha-lrm.service \
      pve-ha-crm.service corosync.service pve-cluster.service; do
    _h "$u"
    systemctl status --no-pager -l -n 0 -- "$u" 2>&1 | head -n 40
  done
  while read -r u _; do
    case $u in pegaprox-ocfs2@*.service|pegaprox-ocfs2-fsck@*.service) ;; *) continue ;; esac
    _h "$u"
    systemctl status --no-pager -l -n 0 -- "$u" 2>&1 | head -n 40
  done < <(systemctl list-units --all --no-legend --plain 'pegaprox-ocfs2@*' 'pegaprox-ocfs2-fsck@*' 2>/dev/null)
  return 0
}
_b_multipath() {
  local f
  if _have multipath; then
    _h 'multipath -ll'
    _bnd ll 20 multipath -ll
  fi
  if _have multipathd; then
    _h 'multipathd show paths'
    _bnd paths 10 multipathd show paths
    _h 'multipathd show maps'
    _bnd maps 10 multipathd show maps
    _h 'multipathd show config'
    _bnd config 10 multipathd show config
  fi
  _f /etc/multipath.conf
  for f in /etc/multipath/conf.d/*.conf; do _f "$f" 16384; done
  _f /etc/multipath/wwids
  return 0
}
# the attributes of a session or a connection that say how it runs; never its username or
# password, which sysfs shows to root
_b_iscsi() {
  local d a
  if _have iscsiadm; then
    _h 'iscsiadm -m session -P 3'
    _bnd session 10 iscsiadm -m session -P 3
    _h 'iscsiadm -m iface'
    _bnd iface 5 iscsiadm -m iface
  fi
  if [ -r /etc/iscsi/iscsid.conf ]; then
    _h '/etc/iscsi/iscsid.conf without comments and without any line about auth'
    grep -v -E '^[[:space:]]*(#|$)' /etc/iscsi/iscsid.conf | grep -v -i auth
  fi
  _f /etc/iscsi/initiatorname.iscsi
  for d in /sys/class/iscsi_session/session*; do
    [ -d "$d" ] || continue
    for a in targetname tpgt state recovery_tmo abort_tmo lu_reset_tmo tgt_reset_tmo ifacename; do
      [ -r "$d/$a" ] || continue
      _v "$d/$a"
      printf '%s %s %s\n' "${d##*/}" "$a" "$v"
    done
  done
  for d in /sys/class/iscsi_connection/connection*; do
    [ -d "$d" ] || continue
    for a in persistent_address persistent_port address port state; do
      [ -r "$d/$a" ] || continue
      _v "$d/$a"
      printf '%s %s %s\n' "${d##*/}" "$a" "$v"
    done
  done
  return 0
}
_b_fc() {
  local d a
  for d in /sys/class/fc_host/host* /sys/class/fc_remote_ports/rport-*; do
    [ -d "$d" ] || continue
    for a in port_name node_name port_id port_state speed roles; do
      [ -r "$d/$a" ] || continue
      _v "$d/$a"
      printf '%s %s %s\n' "${d##*/}" "$a" "$v"
    done
  done
  return 0
}
_b_block() {
  local d n u
  if _have lsblk; then
    _bnd lsblk 8 lsblk -o NAME,KNAME,MAJ:MIN,SIZE,TYPE,WWN,VENDOR,MODEL,SERIAL,STATE,DISC-GRAN,DISC-MAX
  fi
  _h 'device mapper'
  for d in /sys/block/dm-*; do
    [ -d "$d" ] || continue
    _v "$d/dm/name"
    n=$v
    _v "$d/dm/uuid"
    u=$v
    printf '%s %s %s\n' "${d##*/}" "$n" "$u"
  done
  return 0
}
_b_stuck() {
  local f
  if _have ps; then ps -eo pid,stat,wchan:32,etime,comm 2>/dev/null | awk 'NR == 1 || $2 ~ /D/'; fi
  for f in /proc/sys/kernel/hung_task_*; do
    [ -r "$f" ] || continue
    _v "$f"
    printf '%s %s\n' "${f##*/}" "$v"
  done
  return 0
}
_b_net() {
  local f
  if _have ip; then
    _h 'ip -d -o link'
    ip -d -o link 2>/dev/null
    _h 'ip -4 -o addr'
    ip -4 -o addr 2>/dev/null
    _h 'ip route'
    ip route 2>/dev/null
  fi
  for f in /proc/net/bonding/*; do _f "$f" 16384; done
  if _have ss; then
    _h 'ss of o2net'
    ss -tni '( sport = :7777 or dport = :7777 )' 2>/dev/null
  fi
  if _have corosync-cfgtool; then
    _h 'corosync-cfgtool -s'
    _bnd cfgtool 5 corosync-cfgtool -s
  fi
  if _have pvecm; then
    _h 'pvecm status'
    _bnd pvecm 10 pvecm status
  fi
  return 0
}
# /etc/pve is the cluster filesystem: a read there may hang with it
_b_firewall() {
  local h
  if _have pve-firewall; then
    _h 'pve-firewall status'
    _bnd fw 5 pve-firewall status
  fi
  _h /etc/pve/firewall/cluster.fw
  _bnd cluster.fw 3 cat /etc/pve/firewall/cluster.fw
  h=$(hostname -s 2>/dev/null)
  case $h in
    ''|*[!A-Za-z0-9-]*) ;;
    *) _h "/etc/pve/nodes/$h/host.fw"
       _bnd host.fw 3 cat "/etc/pve/nodes/$h/host.fw" ;;
  esac
  return 0
}
_b_ha() {
  local f
  if _have ha-manager; then
    _h 'ha-manager status'
    _bnd ha 10 ha-manager status
  fi
  for f in resources groups rules; do
    _h "/etc/pve/ha/$f.cfg"
    _bnd "$f" 3 cat "/etc/pve/ha/$f.cfg"
  done
  return 0
}
# MK Dec 2026 - the node state of PegaProx, and what node bundles before 13 left in
# /var/lib/pegaprox. A file is read only from a directory root alone can change: the PegaProx
# package gives /var/lib/pegaprox to its service user, whose link there would have root read
# any file into the bundle. Of another one the bundle names what is there, links unfollowed
_b_pegaprox_node() {
  local f
  for f in /var/lib/pegaprox-ocfs2/* /var/lib/pegaprox/ocfs2-* /run/pegaprox/ocfs2-maint; do
    [ -e "$f" ] || [ -L "$f" ] || continue
    if ! _root_only "${f%/*}"; then
      _h "${f%/*}, which another user than root can change"
      find "$f" -maxdepth 1 -printf '%M %u %s %TY-%Tm-%Td %TH:%TM %p\n' 2>/dev/null | head -n 50
    elif [ -L "$f" ]; then
      _h "$f is a symbolic link"
    elif [ -f "$f" ]; then
      _f "$f" 4096
    elif [ -d "$f" ]; then
      _h "$f/"
      find "$f" -maxdepth 1 -printf '%M %s %TY-%Tm-%Td %TH:%TM %p\n' 2>/dev/null | head -n 50
    fi
  done
  for f in /var/log/pegaprox/ocfs2-fsck-*.log; do
    [ -f "$f" ] || continue
    _h "$f, the last 200 lines"
    tail -n 200 -- "$f" 2>/dev/null
  done
  return 0
}
_b_kernel() {
  local re='o2hb|o2net|o2dlm|o2cb|o2quo|ocfs2|OCFS2|dm-|multipath|iscsi|connection[0-9]|session[0-9]|I/O error|blocked for more than|hung_task'
  if _have dmesg; then
    _h 'kernel log of this boot'
    { dmesg --time-format iso 2>/dev/null || dmesg 2>/dev/null; } | grep -E "$re" | tail -n 3000
  fi
  if _have journalctl; then
    _h 'kernel log of the boot before'
    _bnd prev 20 journalctl -k -b -1 -o short-iso --no-pager | grep -E "$re|^prev (rc|hanging|noend|cut)" | tail -n 1500
  fi
  return 0
}
# MK Dec 2026 - the journal of the units in two reads, each with a time of its own inside that
# of the section, so a slow read leaves "<tag> hanging" or "<tag> rc 124" and the lines it got,
# never a section the bundle had to give up. The instances of the two templates come from the
# datastores this node keeps a .conf of and the units systemd has loaded: -F listed the values
# of the whole journal, every boot of it, and ran past 60 s on a node back from a crash (2.6
# GB, 26 files of unclean stops). A pattern in -u went through every unit name the same way.
# The newest lines are those the units log themselves (_SYSTEMD_UNIT=) and the failure records
# systemd keeps of them: -u also takes the start and stop lines systemd logs of each unit, and
# on a node up for a day the retry timer and the gate filled 3552 of 3900 lines with them, and
# no HA, corosync, multipath, iSCSI or o2cb line was left. The start of the boot is read apart,
# with those lines, as it brings the SAN, o2cb and the mounts up.
_jfirst() {
  local n=$1 t=$2
  local -a st
  shift 2
  timeout -k 1 "$t" "$@" | head -n "$n"
  st=("${PIPESTATUS[@]}")
  # 141: head had its lines and closed the pipe, a read that went as far as it should
  case ${st[0]} in 0|141) return 0 ;; esac
  return "${st[0]}"
}
_b_journal() {
  local u f id
  local -a units own sd
  local -A seen
  _have journalctl || return 69
  units=(o2cb.service ocfs2.service pegaprox-ocfs2-san.service pegaprox-ocfs2-gate.service
    pegaprox-ocfs2-retry.service pegaprox-ocfs2-hbwatch.service pegaprox-ocfs2-jfence.service
    pegaprox-ocfs2-vmlock.service pegaprox-ocfs2-trim.service multipathd.service iscsid.service open-iscsi.service
    pve-ha-lrm.service pve-ha-crm.service corosync.service pve-cluster.service)
  for f in /etc/pegaprox/ocfs2/*.conf; do
    id=${f##*/}
    id=${id%.conf}
    case $id in domain|bundle) continue ;; esac
    [[ $id =~ ^[A-Za-z][A-Za-z0-9_.-]{0,62}[A-Za-z0-9]$ ]] || continue
    units+=("pegaprox-ocfs2@$id.service" "pegaprox-ocfs2-fsck@$id.service")
  done
  while read -r u _; do
    [[ $u =~ ^pegaprox-ocfs2(-fsck)?@[A-Za-z][A-Za-z0-9_.-]{0,62}[A-Za-z0-9]\.service$ ]] && units+=("$u")
  done < <(timeout -k 1 %%JOURNAL_NAMES_S%% systemctl list-units --all --no-legend --plain 'pegaprox-ocfs2@*' \
    'pegaprox-ocfs2-fsck@*' 2>/dev/null)
  own=(); sd=()
  for u in "${units[@]}"; do
    [ -z "${seen[$u]:-}" ] || continue
    [ "${#seen[@]}" -lt %%JOURNAL_UNITS_MAX%% ] || break
    seen[$u]=1
    own+=("_SYSTEMD_UNIT=$u")
    sd+=(-u "$u")
  done
  # the same units again for the records systemd keeps of a unit that failed, of a process
  # that exited with an error and of a restart
  own+=(+ MESSAGE_ID=%%JOURNAL_FAILED_IDS%%)
  for u in "${!seen[@]}"; do own+=("UNIT=$u"); done
  _h 'journal of the OCFS2, SAN, HA and cluster units of this boot: the newest %%JOURNAL_NEW%% of their own lines and of what systemd logged of their failures, in time order'
  _bnd jn %%JOURNAL_NEW_S%% timeout -k 1 %%JOURNAL_NEW_S%% journalctl -b -o short-iso --no-pager -n %%JOURNAL_NEW%% "${own[@]}"
  _h 'the start of this boot: the first %%JOURNAL_BOOT%% lines of the same units, with what systemd logged of them'
  _bnd jb %%JOURNAL_BOOT_S%% _jfirst %%JOURNAL_BOOT%% %%JOURNAL_BOOT_S%% journalctl -b -o short-iso --no-pager "${sd[@]}"
  return 0
}
_b_locks() {
  local d f u now mp dev out name n
  now=${EPOCHREALTIME//[!0-9]/}
  for d in /sys/kernel/debug/ocfs2/*/; do
    f=${d}locking_state
    [ -r "$f" ] || continue
    u=${d%/}
    _h "locking_state of ${u##*/}"
    head -c 4194305 -- "$f" | awk -v now="${now:-0}" -v lim=4194304 -v top=200 -v tops=100 '%%LOCKSTATE_AWK%%'
  done
  for d in /sys/kernel/debug/o2dlm/*/; do _f "${d}dlm_state" 65536; done
  if ! _have debugfs.ocfs2 || ! _have findmnt; then return 0; fi
  while read -r mp dev; do
    case $dev in /dev/*) ;; *) continue ;; esac
    _h "fs_locks -B of $mp"
    out=$(_bnd fs_locks 10 debugfs.ocfs2 -R 'fs_locks -B' "$dev")
    printf '%s\n' "$out"
    n=0
    while IFS= read -r name; do
      n=$((n + 1))
      [ "$n" -le 20 ] || break
      _h "dlm_locks $name of $mp"
      _bnd dlm 4 debugfs.ocfs2 -R "dlm_locks $name" "$dev"
    done < <(printf '%s\n' "$out" | sed -n 's/^fs_locks | Lockres: \([A-Z][0-9A-Fa-f]\{6,40\}\)\([[:space:]].*\)\{0,1\}$/\1/p')
  done < <(findmnt -rn -t ocfs2 -o TARGET,SOURCE 2>/dev/null)
  return 0
}
'''


def _script():
    funcs = _FUNCS.replace('%%NODE_REDACTION%%', NODE_REDACTION) \
        .replace('%%LOCKSTATE_AWK%%', ocfs2_probe.LOCKSTATE_AWK)
    for key, value in (('JOURNAL_NAMES_S', JOURNAL_NAMES_S), ('JOURNAL_UNITS_MAX', JOURNAL_UNITS_MAX),
                       ('JOURNAL_NEW_S', JOURNAL_NEW_S), ('JOURNAL_NEW', JOURNAL_NEW),
                       ('JOURNAL_BOOT_S', JOURNAL_BOOT_S), ('JOURNAL_BOOT', JOURNAL_BOOT),
                       ('JOURNAL_FAILED_IDS', ' MESSAGE_ID='.join(JOURNAL_FAILED_IDS))):
        funcs = funcs.replace(f'%%{key}%%', str(value))
    if re.search(r'%%[A-Z_]+%%', funcs) or "'" in NODE_REDACTION:
        raise ValueError('the bundle script cannot be put together')
    names = ocfs2_probe._functions(ocfs2_probe._FRAME) + ocfs2_probe._functions(funcs)
    # the sections run through bash -c and need these; the frame's own run in this shell
    body = [ocfs2_probe._FRAME, funcs,
            'export -f ' + ' '.join(n for n in names if n not in ('_cap', '_sec', '_rsec', '_red')),
            f'PP_STOP={NODE_TIMEOUT - ocfs2_probe.BUDGET_MARGIN}', f'PP_MIN={ocfs2_probe.SECTION_MIN}',
            f"echo '{BUNDLE_HEADER}'"]
    for name, secs, cap, fn in SECTIONS:
        body.append(f'_rsec {name} {secs} {cap} {fn}')
    body.append(f"echo '{BUNDLE_SENTINEL}'")
    return '\n'.join(body) + '\n'


BUNDLE_SCRIPT = _script()


class BundleRefused(Exception):
    """A bundle that does not start, with the status and code of the route's answer."""

    def __init__(self, message, status=409, code=None, bundle_id=None):
        super().__init__(message)
        self.message, self.status, self.code, self.bundle_id = message, status, code, bundle_id


# ---------------------------------------------------------------------------
# what leaves the system
# ---------------------------------------------------------------------------

def redact(text):
    """(text, lines dropped): the node's rule once more, then API tokens, cookies, CSRF tokens,
    tickets and private keys as <removed>; last, a line that still reads like a password or a
    secret goes whole and is counted."""
    text = _NODE_RX.sub(lambda m: m.group(1) + REMOVED, str(text or ''))
    for _what, rx in _SERVER_RX:
        text = rx.sub(REMOVED, text)
    kept, dropped = [], 0
    for line in text.split('\n'):
        if _LEAK_RX.search(line):
            dropped += 1
            continue
        kept.append(line)
    return '\n'.join(kept), dropped


def node_cap(count):
    """MiB each node may answer: 8 for a small domain, less for a big one, never below 2."""
    return max(2, min(8, 96 // max(1, int(count))))


def split_answer(out):
    """(sections, whole, error) of a node's answer, as much of it as came: sections {name:
    {'state', 'rc', 'text'}}; whole only for an answer with its end line and no section cut.
    A section without its end, one cut at its cap, and every section after where the answer
    broke off are 'cut' or missing; error says why nothing at all can be read."""
    lines = str(out or '').split('\n')
    start = None
    for i, line in enumerate(lines):
        if line.rstrip('\r') == BUNDLE_HEADER:
            start = i
    if start is None:
        return {}, False, 'the answer has no bundle header'
    sections, cur, ended, odd = {}, None, False, False
    for line in lines[start + 1:]:
        if line == BUNDLE_SENTINEL:
            ended = True
            break
        if line.startswith('|'):
            if cur is not None and cur['state'] != 'cut':
                cur['lines'].append(line[1:])
            continue
        if line == '~~cut' and cur is not None:
            cur['state'] = 'cut'
            continue
        if line.startswith('~~s '):
            if cur is not None and cur['state'] == 'open':
                cur['state'] = 'cut'
            name = line[4:]
            cur = {'state': 'open', 'rc': None, 'lines': []} if re.fullmatch(r'[a-z][a-z0-9_]{0,31}', name) and \
                name not in sections else None
            if cur is not None:
                sections[name] = cur
            continue
        if line.startswith('~~e ') and cur is not None:
            parts = line.split(' ')
            if len(parts) == 3 and parts[2].isdigit():
                rc = int(parts[2])
                cur['rc'] = rc
                if cur['state'] == 'open':
                    cur['state'] = ('ok' if rc == 0 else 'absent' if rc == ocfs2_probe.RC_ABSENT
                                    else 'timeout' if rc in ocfs2_probe.RC_TIMEOUT
                                    else 'skipped' if rc == ocfs2_probe.RC_SKIPPED else 'failed')
            cur = None
            continue
        # what the SSH read added when it cut the answer, or anything else outside the frame
        odd = True
    for sec in sections.values():
        if sec['state'] == 'open':
            sec['state'] = 'cut'
    out = {n: {'state': s['state'], 'rc': s['rc'], 'text': '\n'.join(s['lines'])} for n, s in sections.items()}
    whole = ended and not odd and all(s['state'] != 'cut' for s in out.values())
    return out, whole, None


def collect(mgr, nodes, online=None, opener=None):
    """{node: {'state': 'read' | 'cut' | 'unreadable' | 'offline', 'error', 'bytes', 'cut',
    'sections'}} of BUNDLE_SCRIPT on each node; online {node: bool} as Proxmox VE lists them, a
    node it has offline is not logged in to."""
    nodes = sorted(nodes)
    out = {n: {'state': 'offline', 'error': 'offline in Proxmox VE: not logged in to', 'bytes': 0, 'cut': False,
               'sections': {}} for n in nodes if online is not None and not online.get(n)}
    todo = [n for n in nodes if n not in out]
    if not todo:
        return out
    limit = node_cap(len(nodes)) * MIB
    # reads only; a plain thread's SSH command needs to say so in an automatic group
    with ha.reading():
        shells, errors = nodejobs.open_shells(mgr, todo, opener=opener or _opener)
        try:
            got = nodejobs.per_node(shells, lambda s: s.run(BUNDLE_SCRIPT, timeout=NODE_TIMEOUT, limit=limit),
                                    NODE_TIMEOUT)
        finally:
            nodejobs.close_all(shells)
    for n in todo:
        if n in errors:
            out[n] = {'state': 'unreadable', 'error': nodejobs.short(errors[n], 300), 'bytes': 0, 'cut': False,
                      'sections': {}}
            continue
        r = got.get(n)
        rc, text, err = r if isinstance(r, (tuple, list)) and len(r) == 3 else (None, '', 'no answer in time')
        sections, whole, why = split_answer(text)
        if why or not sections:
            said = why or 'the answer holds no section'
            # MK Dec 2026 - the view and MANIFEST.txt show this error: the node's stderr goes
            # through the same rules as every text of the archive first
            err = nodejobs.short(nodejobs.scrub(redact(err)[0]), 200) if err else ''
            out[n] = {'state': 'unreadable', 'bytes': len(text or ''), 'cut': False, 'sections': {},
                      'error': f'{said} (exit {rc}{", " + err if err else ""})'}
            continue
        cut = not whole or len(text) >= limit
        out[n] = {'state': 'cut' if cut else 'read', 'error': None if not cut else
                  f'cut at {limit // MIB} MiB' if len(text) >= limit else 'the answer broke off',
                  'bytes': len(text), 'cut': cut, 'sections': sections}
    return out


# ---------------------------------------------------------------------------
# what PegaProx keeps of the domain
# ---------------------------------------------------------------------------

def _json(obj):
    return json.dumps(obj, indent=1, sort_keys=True, default=str) + '\n'


_WORD = re.compile(r'[A-Za-z0-9_.-]+')


def _log_marks(cid):
    """(the words that name this cluster in a log line, the words that name another): the
    cluster ids, the ids of their OCFS2 jobs, and the domain names no two clusters share."""
    from pegaprox.core.db import get_db
    from pegaprox.globals import cluster_managers
    conn = get_db().conn
    jobs = conn.execute('SELECT id, cluster_id FROM ocfs2_jobs').fetchall()
    doms = conn.execute('SELECT name, cluster_id FROM ocfs2_domains').fetchall()
    clusters = {str(c) for c in cluster_managers} | {r['cluster_id'] for r in jobs} | {r['cluster_id'] for r in doms}
    owners = {}
    for r in doms:
        owners.setdefault(r['name'], set()).add(r['cluster_id'])
    mine = {cid} | {r['id'] for r in jobs if r['cluster_id'] == cid} | \
        {n for n, cs in owners.items() if cs == {cid}}
    theirs = (clusters - {cid}) | {r['id'] for r in jobs if r['cluster_id'] != cid} | \
        {n for n, cs in owners.items() if cs != {cid}}
    return mine, theirs - mine


def _server_log(cid):
    """The last LOG_LINES lines with [OCFS2] of the file the root logger writes that name this
    cluster (its id, its domain or one of its jobs) and no other one; None without a file. A
    line that names no cluster at all stays out as well: it may be another one's."""
    mine, theirs = _log_marks(cid)
    for h in logging.getLogger().handlers:
        path = getattr(h, 'baseFilename', None)
        if not path or not os.path.isfile(path):
            continue
        try:
            with open(path, 'rb') as fh:
                fh.seek(max(0, os.path.getsize(path) - LOG_READ_MAX))
                lines = fh.read().decode('utf-8', errors='replace').splitlines()
        except OSError as e:
            return f'the log of this PegaProx could not be read: {type(e).__name__}\n'
        keep = []
        for ln in lines:
            if '[OCFS2]' not in ln:
                continue
            words = set(_WORD.findall(ln))
            if words & mine and not words & theirs:
                keep.append(ln)
        return '\n'.join(keep[-LOG_LINES:]) + '\n'
    return None


def _pve(mgr, rec, cached):
    out = {}
    for path in ('/cluster/config/nodes', '/cluster/ha/resources', '/cluster/ha/status/current'):
        out[path] = ocfs2_health.pve_list(mgr, path)
    sids = sorted(set((cached or {}).get('storages_on') or ()) |
                  {s for ds in rec.get('datastores') or () for s in [ds.get('storeid')] if s})
    for sid in sids:
        st, data = ocfs2_health.pve_read(mgr, f'/storage/{sid}')
        out[f'/storage/{sid}'] = data if st == 200 else f'not read (HTTP {st})'
    seen = set((cached or {}).get('guests_read') or ())
    guests = ocfs2_health.pve_list(mgr, '/cluster/resources?type=vm')
    out['/cluster/resources?type=vm'] = None if guests is None else \
        [g for g in guests if ocfs2_health._vmid(g.get('vmid')) in seen]
    return out


def pegaprox_part(cid, rec, mgr=None):
    """{name: text} of what PegaProx keeps of a domain: rec is _domain()'s record."""
    from pegaprox.background import ocfs2_aio
    from pegaprox.core import ocfs2_jobs
    from pegaprox.constants import PEGAPROX_BUILD, PEGAPROX_VERSION
    name = rec['name']
    out = {}

    def put(key, fn):
        try:
            out[key] = fn()
        except Exception as e:
            log.warning(f"[OCFS2] support bundle of {name}: {key} not read: {type(e).__name__}: {e}")
            out[key] = f'not read: {type(e).__name__}\n'
    put('domain.json', lambda: _json(rec['row']))
    cached = ocfs2_health.cached(cid, name)
    put('status.json', lambda: _json({k: v for k, v in (cached or {}).items() if k != 'carry'} or None))
    put('jobs.json', lambda: _json([dict(ocfs2_jobs.view(r), domain=r.get('domain'))
                                    for r in ocfs2_state.list_jobs(cid, 100) if r.get('domain') == name]))
    put('aio.json', lambda: _json(ocfs2_aio.status(cid, name)))
    put('switches.json', lambda: _json(ocfs2_state.switches()))

    def versions():
        from pegaprox.core import ocfs2_kernels
        ship = ocfs2_health.shipped()
        return _json({'pegaprox': PEGAPROX_VERSION, 'build': PEGAPROX_BUILD,
                      'node_scripts': ship[0] if ship else None, 'node_scripts_sha256': ship[1] if ship else None,
                      'kernels_shipped': list(ocfs2_kernels.SHIPPED), 'kernels_bad': list(ocfs2_kernels.BAD),
                      'kernels_admin': ocfs2_state.list_kernels()})
    put('versions.json', versions)
    if mgr is not None:
        put('pve.json', lambda: _json(_pve(mgr, rec, cached)))
    put('server-log.txt', lambda: _server_log(cid) or 'the root logger writes no file\n')
    return out


def _domain(cid, name):
    """{'name', 'managed', 'nodes', 'datastores', 'row'} of a domain PegaProx manages or a
    discovery found, None for one it knows nothing of."""
    for d in ocfs2_state.list_domains(cid):
        if d['name'] == name:
            return {'name': name, 'managed': True, 'nodes': sorted(n['node'] for n in d['nodes']),
                    'datastores': [{'storeid': s['storeid']} for s in d['datastores']], 'row': d}
    for v in ocfs2_health.status(cid)['domains']:
        if not v.get('managed') and v.get('domain') == name:
            return {'name': name, 'managed': False, 'nodes': sorted(v.get('nodes') or ()),
                    'datastores': [{'storeid': s.get('storeid')} for s in v.get('datastores') or ()], 'row': v}
    return None


# ---------------------------------------------------------------------------
# the archive
# ---------------------------------------------------------------------------

def _dir():
    from pegaprox.core.db import get_db
    path = os.path.join(os.path.dirname(os.path.abspath(get_db().db_path)), DIR_NAME)
    os.makedirs(path, mode=0o700, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def _manifest(e, nodes, files, dropped, rules):
    lines = ['PegaProx OCFS2 support bundle', '',
             f"domain      {e['domain']} ({'managed' if e['managed'] else 'discovered, not managed'})",
             f"cluster     {e['cid']}", f"created     {_iso(e['created_at'])} by {e['by'] or 'unknown'}",
             f"bundle id   {e['id']}", '', 'nodes:']
    for n, r in sorted(nodes.items()):
        what = r['state'] + (f": {r['error']}" if r.get('error') else '')
        lines.append(f"  {n:<24} {what}, {r['bytes']} bytes")
    lines += ['', 'sections (node/section: state, bytes after redaction):']
    for n, r in sorted(nodes.items()):
        for name, _s, _c, _f in SECTIONS:
            sec = r['sections'].get(name)
            if sec is None:
                if r['state'] in ('read', 'cut'):
                    lines.append(f'  {n}/{name}: missing (the answer ended before it)')
                continue
            # a bounded read inside the section that hung or broke off leaves it partial, whatever
            # the section's own exit code says
            short = _short_reads(sec.get('text') or '')
            state = 'partial' if short and sec['state'] == 'ok' else sec['state']
            lines.append(f"  {n}/{name}: {state}" + (f" (exit {sec['rc']})" if sec['rc'] not in (0, None)
                                                         else '')
                         + (f" ({', '.join(f'{t} {w}' for t, w in short)})" if short else '')
                         + f", {sec['bytes']} bytes")
    lines += ['', 'redaction:', f'  on each node: sed -E {NODE_REDACTION!r}', '  here: the same rule, then '
              + ', '.join(w for w, _rx in _SERVER_RX) + ' as <removed>; last, any line that still reads like a '
              'password or a secret is dropped', f'  lines dropped here: {dropped}']
    lines += [f'  rules applied: {r}' for r in rules]
    lines += ['', 'sha256 of each file:'] + [f'  {h}  {p}' for p, h in sorted(files.items())]
    return '\n'.join(lines) + '\n'


_SHORT_READ = re.compile(r'^([A-Za-z0-9_.@:-]{1,64}) (hanging|noend|cut|rc 124|rc 137)$', re.M)


# the journal reads end 0 when they read what they should; any other exit is a read that failed
_JOURNAL_FAILED = re.compile(r'^(jn|jb) rc ([1-9][0-9]{0,2})$', re.M)


def _short_reads(text):
    """[(tag, how)] of the bounded reads in a section's text that did not end with an exit
    code: 'hanging' (no line for their time), 'noend' or 'cut'; and 'timeout' for one whose
    own time limit ended it (exit 124, or 137 when it had to be killed), with what it read
    until then in the section; and 'exit N' for a journal read that failed otherwise."""
    out = [(m.group(1), 'timeout' if m.group(2).startswith('rc ') else m.group(2))
           for m in _SHORT_READ.finditer(text)]
    out += [(m.group(1), f'exit {m.group(2)}') for m in _JOURNAL_FAILED.finditer(text)
            if m.group(2) not in ('124', '137')]
    return out


def _iso(epoch):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(epoch))


def _pack(e, nodes, part):
    """The tar.gz of a bundle at its path, whole or not at all: (size, sha256, lines dropped)."""
    top = f"pegaprox-ocfs2-{e['safe']}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime(e['created_at']))}"
    texts, dropped = {}, 0
    for name, text in sorted(part.items()):
        texts[f'{top}/pegaprox/{name}'], d = redact(text)
        dropped += d
    for n, r in sorted(nodes.items()):
        for name, sec in sorted(r['sections'].items()):
            text, d = redact(sec['text'])
            dropped += d
            sec['bytes'] = len(text.encode('utf-8', errors='replace'))
            texts[f'{top}/nodes/{n}/{name}.txt'] = text + ('\n' if text and not text.endswith('\n') else '')
    files = {p: hashlib.sha256(t.encode('utf-8', errors='replace')).hexdigest() for p, t in texts.items()}
    texts[f'{top}/MANIFEST.txt'] = _manifest(e, nodes, {p[len(top) + 1:]: h for p, h in files.items()}, dropped,
                                             ['node side sed', 'server side patterns', 'line drop'])
    fd, tmp = tempfile.mkstemp(prefix=f".{e['id']}.", suffix='.part', dir=os.path.dirname(e['path']))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'wb') as raw:
            with tarfile.open(fileobj=raw, mode='w:gz') as tar:
                for path, text in sorted(texts.items(), key=lambda kv: (not kv[0].endswith('MANIFEST.txt'), kv[0])):
                    data = text.encode('utf-8', errors='replace')
                    info = tarfile.TarInfo(path)
                    info.size, info.mode, info.mtime = len(data), 0o600, int(e['created_at'])
                    tar.addfile(info, io.BytesIO(data))
        size = os.path.getsize(tmp)
        if size > GZ_MAX:
            raise BundleRefused(f'The bundle is too large ({size // MIB} MiB packed, at most {GZ_MAX // MIB} MiB)',
                                500, 'bundle_too_large')
        h = hashlib.sha256()
        with open(tmp, 'rb') as fh:
            for block in iter(lambda: fh.read(MIB), b''):
                h.update(block)
        os.replace(tmp, e['path'])
        return size, h.hexdigest(), dropped
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


# ---------------------------------------------------------------------------
# the registry
# ---------------------------------------------------------------------------

_lock = threading.Lock()
_bundles = {}                     # id -> entry
_starts = {}                      # cluster id -> [start times of the last hour]
_now = time.time
_opener = None


def _spawn(fn, *args):
    threading.Thread(target=fn, args=args, daemon=True, name=f'ocfs2-bundle-{args[0] if args else ""}').start()


def view(cid, bid):
    """The public view of a bundle of `cid`, None for one this process does not hold."""
    with _lock:
        e = _bundles.get(bid) if isinstance(bid, str) else None
        if e is None or e['cid'] != cid:
            return None
        return _view(e)


def _view(e):
    return {'id': e['id'], 'domain': e['domain'], 'state': e['state'],
            'nodes': {n: {k: r.get(k) for k in ('state', 'bytes', 'cut', 'error')} for n, r in sorted(e['nodes'].items())},
            'size_bytes': e['size'], 'sha256': e['sha256'], 'created_at': e['created_at'],
            'expires_at': e['expires_at'], 'error': e['error'], 'filename': e['filename']}


def file_of(cid, bid):
    """(path, filename, sha256) of a finished bundle of `cid`, None otherwise."""
    with _lock:
        e = _bundles.get(bid) if isinstance(bid, str) else None
        if e is None or e['cid'] != cid or e['state'] != 'done' or e['expires_at'] <= _now():
            return None
        if not os.path.isfile(e['path']):
            return None
        return e['path'], e['filename'], e['sha256']


def running(cid):
    with _lock:
        return next((b for b, e in _bundles.items() if e['cid'] == cid and e['state'] == 'running'), None)


def start(cid, domain, user='', ip=None):
    """Start the bundle of `domain` in cluster `cid`; the view of the new bundle. Raises
    BundleRefused: 404 no such domain, 409 bundle_running (one of this cluster runs) or
    bundle_busy (BUNDLES_AT_ONCE run), 429 bundle_rate (PER_HOUR started this hour), 503 a
    cluster that is not connected."""
    sweep()
    mgr = cluster_managers.get(cid)
    if mgr is None or not getattr(mgr, 'is_connected', False):
        raise BundleRefused('The cluster is not connected', 503, 'not_connected')
    if not isinstance(domain, str) or not NAME_RE.fullmatch(domain):
        raise BundleRefused('domain: the name of an OCFS2 domain of this cluster', 400, 'bad_domain')
    rec = _domain(cid, domain)
    if rec is None:
        raise BundleRefused(f'PegaProx knows no OCFS2 domain {domain} in this cluster', 404, 'no_domain')
    if len(rec['nodes']) > NODES_MAX:
        raise BundleRefused(f'The domain lists more than {NODES_MAX} nodes', 400, 'too_many_nodes')
    now = _now()
    with _lock:
        mine = next((b for b, e in _bundles.items() if e['cid'] == cid and e['state'] == 'running'), None)
        if mine:
            raise BundleRefused('A support bundle of this cluster is being collected already', 409, 'bundle_running',
                                bundle_id=mine)
        if sum(1 for e in _bundles.values() if e['state'] == 'running') >= BUNDLES_AT_ONCE:
            raise BundleRefused('Other support bundles are being collected; try again in a few minutes', 409,
                                'bundle_busy')
        recent = [t for t in _starts.get(cid, ()) if now - t < 3600]
        if len(recent) >= PER_HOUR:
            raise BundleRefused(f'{PER_HOUR} support bundles of this cluster in the last hour; try again later', 429,
                                'bundle_rate')
        bid = secrets.token_hex(8)
        safe = domain if NAME_RE.fullmatch(domain) else 'domain'
        stamp = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime(now))
        e = {'id': bid, 'cid': cid, 'domain': domain, 'managed': rec['managed'], 'safe': safe, 'state': 'running',
             'nodes': {}, 'size': None, 'sha256': None, 'created_at': now, 'expires_at': now + TTL, 'error': None,
             'by': user or '', 'ip': ip, 'path': os.path.join(_dir(), f'{bid}.tar.gz'),
             'filename': f'pegaprox-ocfs2-{safe}-{stamp}.tar.gz'}
        _bundles[bid] = e
        _starts[cid] = recent + [now]
        out = _view(e)
    try:
        _spawn(_run, bid, rec)
    except Exception as exc:
        # MK Dec 2026 - no worker: the entry would read running for good, and hold the cluster's
        # bundle and a place of the instance's limit
        log.error(f"[OCFS2] support bundle {bid} did not start: {type(exc).__name__}: {exc}")
        with _lock:
            _bundles.pop(bid, None)
            left = [t for t in _starts.get(cid, ()) if t != now]
            if left:
                _starts[cid] = left
            else:
                _starts.pop(cid, None)
        raise BundleRefused('The support bundle could not be started', 503, 'not_started') from exc
    return out


def _label(cid):
    name = getattr(getattr(cluster_managers.get(cid), 'config', None), 'name', None)
    return name if isinstance(name, str) and name else cid


def _audit(e, text):
    try:
        from pegaprox.utils.audit import log_audit
        log_audit(e['by'] or 'system', 'ocfs2.bundle.create', text, ip_address=e['ip'], cluster=_label(e['cid']),
                  cluster_id=e['cid'])
    except Exception as exc:
        log.warning(f"[OCFS2] audit of support bundle {e['id']} not written: {exc}")


def _run(bid, rec):
    with _lock:
        e = _bundles.get(bid)
    if e is None:
        return
    nodes, outcome, error, size, digest = {}, 'failed', None, None, None
    try:
        mgr = cluster_managers.get(e['cid'])
        # a node Proxmox VE has no current stats of (its pvestatd hangs) is read all the same
        online = ocfs2_health.readable_nodes(ocfs2_health.pve_list(mgr, '/nodes') or []) or None
        nodes = collect(mgr, rec['nodes'], online)
        part = pegaprox_part(e['cid'], rec, mgr)
        size, digest, dropped = _pack(e, nodes, part)
        outcome = 'done'
    except BundleRefused as exc:
        error = exc.message
    except Exception as exc:
        log.error(f"[OCFS2] support bundle {bid} broke off: {type(exc).__name__}: {exc}", exc_info=True)
        error = f'{type(exc).__name__} - see the PegaProx log'
    # the texts are in the file now; the registry keeps what the view shows
    kept = {n: {k: r.get(k) for k in ('state', 'bytes', 'cut', 'error')} for n, r in nodes.items()}
    with _lock:
        e.update(state=outcome, nodes=kept, size=size, sha256=digest, error=error, expires_at=_now() + TTL)
    said = ', '.join(f"{n} {r['state']}" for n, r in sorted(nodes.items())) or 'no node'
    _audit(e, f"OCFS2 domain {e['domain']}: support bundle {bid} {outcome} ({said})"
              + (f', {size} bytes, sha256 {digest}' if outcome == 'done' else f': {error}'))
    sweep()


def sweep(now=None):
    """Drop what is past its TTL or over the counts, with its file, and delete every file in
    the directory that no entry of this process names. Never raises."""
    now = _now() if now is None else now
    gone = []
    with _lock:
        for b, e in list(_bundles.items()):
            if e['state'] != 'running' and e['expires_at'] <= now:
                gone.append(_bundles.pop(b))
        done = sorted((e for e in _bundles.values() if e['state'] != 'running'), key=lambda x: x['created_at'],
                      reverse=True)
        per = {}
        for e in done:
            per[e['cid']] = per.get(e['cid'], 0) + 1
            if per[e['cid']] > KEEP_PER_CLUSTER:
                gone.append(_bundles.pop(e['id']))
        done = sorted((e for e in _bundles.values() if e['state'] != 'running'), key=lambda x: x['created_at'],
                      reverse=True)
        for e in done[KEEP_MAX:]:
            gone.append(_bundles.pop(e['id']))
        for cid in list(_starts):
            _starts[cid] = [t for t in _starts[cid] if now - t < 3600]
            if not _starts[cid]:
                del _starts[cid]
    try:
        path = _dir()
        for name in os.listdir(path):
            # MK Dec 2026 - whose a file is, is told under the lock right before it goes: a
            # bundle started since the listing has its temporary file or its archive here by now
            with _lock:
                known = {f"{e['id']}.tar.gz" for e in _bundles.values()}
                busy = {e['id'] for e in _bundles.values() if e['state'] == 'running'}
                # a bundle being packed has its temporary file here
                if name in known or (name.endswith('.part') and name[1:17] in busy):
                    continue
                try:
                    os.unlink(os.path.join(path, name))
                except OSError as exc:
                    log.warning(f"[OCFS2] support bundle file {name} not deleted: {exc}")
    except Exception as exc:
        log.warning(f"[OCFS2] support bundles not swept: {exc}")
    return [e['id'] for e in gone]
