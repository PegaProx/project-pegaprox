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
                                124/137 its deadline passed, 75 the script had no
                                time left for it, anything else failed
    ~~end pp-ocfs2-probe        the script came to its end

The sections share one clock: each runs at most until BUDGET_MARGIN seconds before the
deadline of the whole call, and one that comes after that is skipped. A node that hangs
somewhere loses the sections at the end of the list, never the whole answer - the slow and
newer sections run last for that reason.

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
import datetime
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
RC_SKIPPED = 75         # EX_TEMPFAIL: no time was left for the section
# the sections stop this long before the deadline of the call: room for the end line, the
# kill timeout(1) sends 2 s after its TERM, and the way back over SSH
BUDGET_MARGIN = 10
SECTION_MIN = 2         # seconds a section needs at least to be worth starting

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
    ('pp_conf', 10, 128 * 1024, '_pp_conf'),
    # from here on what is newer or may take long: on a slow node these are what the
    # budget drops, not the mounts and paths above
    ('hbwatch', 5, 65536, '_hbwatch'),
    ('trim_state', 10, 65536, '_trim_state'),
    ('dmstat', 10, 256 * 1024, '_dmstat'),
    ('boot', 15, 16384, '_boot'),
    ('mp_policy', 15, 1024 * 1024, '_mp_policy'),
    ('mtu', 15, 32768, '_mtu'),
    ('locks', 15, 256 * 1024, '_locks'),
    ('hb_labels', 15, 64 * 1024, '_hb_labels'),
    # a few thousand image names per datastore
    ('images', 30, 1024 * 1024, '_images'),
    ('qemu', 10, 256 * 1024, '_qemu'),
    ('jfence', 5, 16384, '_jfence'),
    ('vmlock', 10, 512 * 1024, '_vmlock'),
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
         'pegaprox-ocfs2-gate.service', 'pegaprox-ocfs2-retry.timer', 'fstrim.timer',
         'pegaprox-ocfs2-hbwatch.service', 'pegaprox-ocfs2-trim.timer', 'pegaprox-ocfs2-jfence.service',
         'pegaprox-ocfs2-vmlock.timer')
O2CB_KEYS = ('O2CB_ENABLED', 'O2CB_STACK', 'O2CB_BOOTCLUSTER', 'O2CB_HEARTBEAT_THRESHOLD',
             'O2CB_IDLE_TIMEOUT_MS', 'O2CB_KEEPALIVE_DELAY_MS', 'O2CB_RECONNECT_DELAY_MS')
ORPHAN_INODE = re.compile(r'Invalid dinode #([0-9]{1,20}): Corrupt state \(nlink = 0 or mode = [1-9][0-9]{0,5}\)')
# what the task of the line above logs right after it, one line per function the -117 passes
# up through: the reader of the orphan scan one (ocfs2_read_locked_inode), a delete three
# (ocfs2_assign_bh, ocfs2_inode_lock_full_nested, ocfs2_delete_inode)
_ORPHAN_STATUS = re.compile(r'\):ocfs2_[a-z0-9_]+:[0-9]+ ERROR: status = -117\b')
# those by name, for the oldest lines of a window whose refusal line dropped out
_ORPHAN_TAIL = re.compile(r'\):ocfs2_(?:read_locked_inode|assign_bh|inode_lock_full_nested|delete_inode):[0-9]+ '
                          r'ERROR: status = -117\b')
_KTASK = re.compile(r'\(([^,()]{1,64}),([0-9]{1,10}),[0-9]{1,6}\):')
JOURNAL_ABORT = re.compile(r'Aborting journal on device (?P<dev>dm-[0-9]{1,6}|sd[a-z]{1,4})-[0-9]{1,20}\b'
                           r'|JBD2: I/O error when updating journal superblock for (?P<sdev>dm-[0-9]{1,6}|sd[a-z]{1,4})-'
                           r'|\(ocfs2cmt-(?P<uuid>[0-9A-F]{6}),[0-9]{1,10},[0-9]{1,6}\):ocfs2_commit_(?:cache|thread):[0-9]+ ERROR')
# ocfs2_dio_end_io: "Direct IO failed, bytes = %lld", the negative error of the write
_DIO_BYTES = re.compile(r'Direct IO failed, bytes = (-[0-9]{1,4})\b')
# the slab leak of ocfs2_dlm (KMSG_KINDS), in a form both re and grep -E take
DLM_SLAB_LEAK = r'\bBUG o2dlm_[a-z_]{1,32} \(|kmem_cache_destroy o2dlm_[a-z_]{1,32}: Slab cache still has objects'
# /proc/sys/kernel/tainted: 'B', a bad page or a slab the kernel could not free; it stays until
# a reboot
TAINT_BAD_PAGE = 1 << 5
KMSG_KINDS = (
    # (kind, pattern) - the first that matches a line counts it
    # the io_uring probe of a datastore job (qemu-io) fails like this on purpose; a guest logs as kvm
    ('probe_direct_io', re.compile(r'\(qemu-io,[0-9]+,[0-9]+\):ocfs2_dio_end_io:[0-9]+ ERROR: Direct IO failed')),
    ('direct_io_failed', re.compile(r'Direct IO failed')),
    ('beyond_end', re.compile(r'beyond end of device')),
    ('no_free_slots', re.compile(r'no free slots', re.I)),
    ('read_only', re.compile(r'OCFS2: File system is now read-only')),
    # what a thin array says through the SCSI sense data (ASC/ASCQ 27/07, 38/07, 25/00), in
    # the words of the kernel's sense table or as numbers where it was built without it
    ('thin_space_exhausted', re.compile(r'Space allocation failed write protect|critical space allocation error'
                                        r'|ASC=0x27 ASCQ=0x7\b')),
    ('thin_soft_threshold', re.compile(r'[Tt]hin provisioning soft threshold|ASC=0x38 ASCQ=0x7\b')),
    ('lun_lost_permanently', re.compile(r'Logical unit not supported|ASC=0x25 ASCQ=0x0\b')),
    ('dm_io_error', re.compile(r'I/O error, dev dm-[0-9]+|Buffer I/O error on dev dm-[0-9]+')),
    # the orphan scan reads an inode that was deleted while still open, and the kernel refuses
    # its link count of 0 (from 6.19 on, until a kernel fix for orphaned inodes is in); a
    # delete that reads such an inode meets the same refusal. The status lines its task logs
    # right after it belong to it (kmsg_counts)
    ('orphan_inode', ORPHAN_INODE),
    # a node whose journal of a volume could not be written: JBD2 aborts it, and the commit
    # thread of that volume (ocfs2cmt-<the first six of its UUID>) fails from then on, every few
    # seconds until a reboot. ext4 says the first two as well: journal_aborts tells them apart
    ('journal_aborted', JOURNAL_ABORT),
    # MK Dec 2026 - ocfs2_dlm, unloaded when o2cb stops, found lock resources it never freed in
    # its slab caches: "BUG o2dlm_lockname (Tainted: ...): Objects remaining on
    # __kmem_cache_shutdown()" and "kmem_cache_destroy o2dlm_lockres: Slab cache still has
    # objects ...". The kernel is tainted (B) from then on, until a reboot
    ('dlm_slab_leak', re.compile(DLM_SLAB_LEAK)),
    ('ocfs2_error', re.compile(r'OCFS2: ERROR|\):ocfs2_[a-z0-9_]+:[0-9]+ ERROR')),
    # heartbeat.c says all three when two nodes write one slot: a doubled node number or a
    # foreign cluster on the LUN
    ('hb_other_node', re.compile(r'Another node is heartbeating on device|Heartbeat (generation|sequence) mismatch on device')),
    ('hb_all_hung', re.compile(r'o2hb: all nodes hb write hung')),
    ('hb_write_hung', re.compile(r'o2hb: node [0-9]+ hb write hung for [0-9]+s on region')),
    ('hb_write_timeout', re.compile(r'Heartbeat write timeout to device')),
    # a region whose LUN is gone: both lines every 2 s per node, long before failed_regions
    # flips at the dead time
    ('hb_io_error', re.compile(r'o2hb_bio_end_io:[0-9]* ?ERROR: IO Error|o2hb_do_disk_heartbeat:[0-9]* ?ERROR: '
                               r'status = -[0-9]+|o2hb[a-z_]*:[0-9]* ?ERROR: Write error')),
    ('o2net_idle', re.compile(r'o2net: Connection to node .* has been idle for')),
    ('o2net_no_conn', re.compile(r'o2net: No connection established with node')),
    ('o2hb', re.compile(r'\bo2hb\b')),
    ('o2net', re.compile(r'\bo2net\b')),
    ('o2dlm', re.compile(r'\bo2dlm\b')),
)
# the device a kernel line is about: "[sdc]" of a SCSI line, "dev dm-7," of the block layer
_KMSG_DEV = re.compile(r'\[(sd[a-z]{1,4})\]|\bdev (sd[a-z]{1,4}|dm-[0-9]{1,6})\b|\((dm-[0-9]{1,6})\)')

# the QEMUs of a node the qemu section reads, and the line each drive of one gives: werror and
# rerror of the device (-device, Proxmox VE 9) or of the drive (-drive, before), "-" for none
QEMU_MAX = 1000
QEMU_AWK = r'''function opt(s, k,   a, i, n) {
  n = split(s, a, ",")
  for (i = 1; i <= n; i++) if (index(a[i], k "=") == 1) return substr(a[i], length(k) + 2)
  return ""
}
{
  if (prev == "-id" && $0 == vmid) ok = 1
  if (prev == "-device" || prev == "-drive") {
    id = opt($0, "id")
    if (prev == "-drive") sub(/^drive-/, "", id)
    if (id ~ /^(scsi|virtio|sata|ide)[0-9]+$/ && length(id) <= 12) {
      seen[id] = 1
      x = opt($0, "werror"); if (x ~ /^[a-z]+$/ && length(x) <= 16) we[id] = x
      x = opt($0, "rerror"); if (x ~ /^[a-z]+$/ && length(x) <= 16) re[id] = x
    }
  }
  prev = $0
}
END {
  if (!ok) exit
  for (id in seen) printf "drive %s %s %s %s\n", vmid, id, ((id in we) ? we[id] : "-"), ((id in re) ? re[id] : "-")
}'''

# /etc/pegaprox/ocfs2/*.conf: a region list of 32 WWIDs or UUIDs, or two hashes, is longer
# than any other value. Longer than this is no value PegaProx wrote, and is read as unknown
PP_VALUE_MAX = 4096
PP_FILE_MAX = 32768
PP_KEYS_MAX = 64
RESULT_FILE_MAX = 4096          # an fsck result, a trim state
RESULT_KEYS_MAX = 16
# the reason of a refused fsck as its unit writes it: the lock domain left in dlmfs, with the
# way out, takes about 400 characters
FSCK_REASON_MAX = 512
# MK Dec 2026 - an error fsck.ocfs2 1.8.8 prints of its own, outside the "[CODE] ... ? y" lines
# of the problems it asks about, and goes on after: com_err's "<who>: <error> <what>", the who
# a pass (pass0 to pass5, pass1b to pass1d), a source file (extent.c), a function
# (o2fsck_icount_delta) or fsck.ocfs2 itself, and the two plain lines it prints when fix_dot_dot
# found no '..' and when journals could not be replayed. In the lab a repair logged
# "o2fsck_icount_delta: Internal logic failure while droping icount from 0 bt -1 for inode N"
# for the '..' of an orphaned directory whose parent was gone, and still exited 0. A form
# both re and grep -E take, without a quote: the step scripts and the probe put it in quotes
FSCK_OWN_ERROR = (r'^([a-z_][a-z0-9_]*(\.[a-z0-9]+)?|journal recovery): '
                  r'|^Didn.t find a .\.\.. entry to fix'
                  r'|^\*\*\* There were problems replaying journals')
# how many of those lines the fsck status hands the job, each cut to this many characters
FSCK_OWN_NAMED = 5
FSCK_OWN_LINE_MAX = 200

# the lines of /etc/pegaprox/ocfs2/jfence the node's journal fence reads at most; a longer
# file is none it takes, and the fence stays on
JFENCE_LINES = 20
# the same for /etc/pegaprox/ocfs2/vmlock and the VM start guard
VMLOCK_LINES = 20

# what the next boot of a node needs of OCFS2 (modinfo resolves them through modules.dep)
BOOT_MODULES = ('ocfs2', 'ocfs2_stack_o2cb', 'ocfs2_stackglue', 'ocfs2_nodemanager', 'ocfs2_dlm',
                'ocfs2_dlmfs')
BOOT_KERNELS_MAX = 32

# fs_state "Features => Compat: 0x3  Incompat: 0xF750  ROcompat: 0x1"
INCOMPAT_REFCOUNT = 0x1000
ROCOMPAT_UNWRITTEN = 0x1

# locking_state, as dlmglue.c prints it in version 4: tab separated, positions from 1, the
# 64 bytes of the LVB in 11-74. Without CONFIG_OCFS2_FS_STATS fields 75-86 are all 0
LOCKSTATE_VERSION = '0x4'
LOCKSTATE_FIELDS = {
    'version': 1, 'name': 2, 'level': 3, 'flags': 4, 'action': 5, 'unlock_action': 6, 'ro': 7, 'ex': 8,
    'requested': 9, 'blocking': 10, 'gets_pr': 75, 'gets_ex': 76, 'fail_pr': 77, 'fail_ex': 78,
    'total_pr': 79, 'total_ex': 80, 'max_pr': 81, 'max_ex': 82, 'refresh': 83, 'last_pr': 84,
    'last_ex': 85, 'wait': 86,
}
LOCKSTATE_MIN_NF = max(LOCKSTATE_FIELDS.values())
LOCK_BUSY = 0x2                 # OCFS2_LOCK_BUSY in l_flags: a dlm_lock call is under way
# a node with thousands of guests has as many lock resources per datastore; the health look
# reads at most this much of all locking_state files together
LOCKS_READ_MAX = 8 * 1024 * 1024
# the label of a heartbeat region is read only from a device whose last heartbeat write ended
# this recently (o2hb writes every 2 s): a read of one whose writes hang would hang as well
HB_LABEL_FRESH_MS = 10000
LOCK_WAITERS_MAX = 10
LOCK_SLOW_MAX = 5
LOCK_NAME = re.compile(r'^[A-Z][0-9A-Fa-f]{6,40}\Z')
DLM_LEVELS = {-1: 'IV', 0: 'NL', 1: 'CR', 2: 'CW', 3: 'PR', 4: 'PW', 5: 'EX'}
LOCK_TYPES = {'M': 'inode', 'W': 'read/write', 'O': 'open', 'D': 'data', 'N': 'dentry', 'S': 'superblock',
              'P': 'orphan scan', 'Q': 'quota', 'R': 'rename', 'F': 'flock', 'T': 'refcount',
              'Y': 'nfs sync', 'I': 'trim'}
# lock names that carry a block number: type, 6 pad, 16 hex block, 8 hex generation
_LOCK_BLOCK_TYPES = 'MWODTF'

# One locking_state through awk -v now=<us since the epoch, 0 unknown> -v lim=<bytes>
# -v top=<waiters> -v tops=<slow locks>. It prints
#   count <lockres> <waiting> <busy> <odd> <cut 0|1>
#   tot <gets_pr> <gets_ex> <fail_pr> <fail_ex> <ns_pr> <ns_ex>
#   wait <name> <age_us|-1> <level> <requested> <blocking> <ro> <ex>     oldest first
#   slow <name> <max_pr_us> <max_ex_us>                                 longest first
#   end <bytes read>
# A line of another version or short of fields is counted as odd, never read as "no
# waiter". POSIX awk only: mawk has no strtonum, no asort and, before 2020, no {n,m}.
# Numbers go out through %.0f, as mawk prints big integers in %g otherwise
_LOCKSTATE_AWK = r'''function hex(s,   i, c, v) {
  s = tolower(s)
  if (substr(s, 1, 2) != "0x" || length(s) < 3) return -1
  v = 0
  for (i = 3; i <= length(s); i++) {
    c = index("0123456789abcdef", substr(s, i, 1))
    if (c == 0) return -1
    v = v * 16 + c - 1
  }
  return v
}
function keep(age, nm, lv, rq, bl, ro, ex,   i) {
  if (nw < top) nw++
  else if (age <= wa[nw]) return
  for (i = nw; i > 1 && wa[i - 1] < age; i--) {
    wa[i] = wa[i - 1]; wn[i] = wn[i - 1]; wl[i] = wl[i - 1]; wr[i] = wr[i - 1]
    wb[i] = wb[i - 1]; wo[i] = wo[i - 1]; we[i] = we[i - 1]
  }
  wa[i] = age; wn[i] = nm; wl[i] = lv; wr[i] = rq; wb[i] = bl; wo[i] = ro; we[i] = ex
}
function slow(m, nm, pr, ex,   i) {
  if (ns < tops) ns++
  else if (m <= sm[ns]) return
  for (i = ns; i > 1 && sm[i - 1] < m; i--) {
    sm[i] = sm[i - 1]; sn[i] = sn[i - 1]; sp[i] = sp[i - 1]; se[i] = se[i - 1]
  }
  sm[i] = m; sn[i] = nm; sp[i] = pr; se[i] = ex
}
BEGIN { FS = "\t" }
{
  n += length($0) + 1
  if (n > lim) { cut = 1; exit }
  f = hex($%%flags%%)
  if ($%%version%% != "%%VERSION%%" || NF < %%MIN_NF%% || f < 0) { odd++; next }
  res++
  if (int(f / %%BUSY%%) % 2) busy++
  nm = $%%name%%
  gsub(/[^A-Za-z0-9]/, "?", nm)
  gp += $%%gets_pr%%; ge += $%%gets_ex%%; fp += $%%fail_pr%%; fe += $%%fail_ex%%
  tp += $%%total_pr%%; te += $%%total_ex%%
  w = $%%wait%% + 0
  if (w > 0) {
    waiting++
    age = now > 0 ? now - w : -1
    if (now > 0 && age < 0) age = 0
    keep(age, nm, $%%level%% + 0, $%%requested%% + 0, $%%blocking%% + 0, $%%ro%% + 0, $%%ex%% + 0)
  }
  mp = $%%max_pr%% + 0; mx = $%%max_ex%% + 0
  if (mp > 0 || mx > 0) slow(mp > mx ? mp : mx, nm, mp, mx)
}
END {
  printf "count %d %d %d %d %d\n", res, waiting, busy, odd, cut
  printf "tot %.0f %.0f %.0f %.0f %.0f %.0f\n", gp, ge, fp, fe, tp, te
  for (i = 1; i <= nw; i++)
    printf "wait %s %.0f %.0f %.0f %.0f %.0f %.0f\n", wn[i], wa[i], wl[i], wr[i], wb[i], wo[i], we[i]
  for (i = 1; i <= ns; i++)
    printf "slow %s %.0f %.0f\n", sn[i], sp[i], se[i]
  printf "end %.0f\n", n
}
'''


def _lockstate_awk():
    text = _LOCKSTATE_AWK
    for name, pos in LOCKSTATE_FIELDS.items():
        text = text.replace(f'%%{name}%%', str(pos))
    text = text.replace('%%VERSION%%', LOCKSTATE_VERSION).replace('%%MIN_NF%%', str(LOCKSTATE_MIN_NF)) \
        .replace('%%BUSY%%', str(LOCK_BUSY))
    # it goes between single quotes, in the probe and in the steps that read locks
    if "'" in text or re.search(r'%%[a-zA-Z_]+%%', text):
        raise ValueError('the locking_state program cannot be quoted as it is')
    return text


LOCKSTATE_AWK = _lockstate_awk()

MTU_DESTS_MAX = 64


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
# PP_STOP is the second of the script after which no section may run: a section gets what
# is left of it at most, and none at all once less than PP_MIN is left
_sec() {
  local t=$2 left=$((PP_STOP - SECONDS))
  printf '~~s %s\n' "$1"
  if [ "$left" -lt "$PP_MIN" ]; then
    printf '~~e %s 75\n' "$1"
    return 0
  fi
  [ "$t" -le "$left" ] || t=$left
  timeout -k 2 "$t" bash -c "$4" 2>/dev/null </dev/null | _cap "$3"
  printf '~~e %s %s\n' "$1" "${PIPESTATUS[0]}"
}
_v() { v=; [ -r "$1" ] && IFS= read -r v < "$1"; v=${v//[![:graph:]]/?}; v=${v:--}; }
_t() { v=; [ -r "$1" ] && IFS= read -r v < "$1"; v=${v//[![:print:]]/?}; v=${v:--}; }
# MK Dec 2026 - whether root alone can change the directory $1 and every one above it: each a
# directory and no link, root's, not writable by group or others. The node state of PegaProx
# is read only from such a one (the PegaProx package gives /var/lib/pegaprox to its service
# user). base is the root the paths of the probe hang from: / on a node; a test that puts them
# under a directory of its own moves this one along, and that directory's owner stands for root.
# find, not stat: a stat that hangs on a mount stands for the mounts alone
_root_only() {
  local base=/var/lib/pegaprox-ocfs2/ cur owner=0 part how
  local -a parts
  base=${base%var/lib/pegaprox-ocfs2/}; base=${base%/}
  if [ -n "$base" ]; then owner=$(find "$base" -maxdepth 0 -printf '%U' 2>/dev/null) || return 1; fi
  cur=$base
  IFS=/ read -r -a parts <<< "${1#"$base"}"
  for part in "${parts[@]}"; do
    [ -n "$part" ] || continue
    cur=$cur/$part
    if [ -L "$cur" ] || [ ! -d "$cur" ]; then return 1; fi
    how=$(find "$cur" -maxdepth 0 -printf '%U %m' 2>/dev/null) || return 1
    if [ "${how%% *}" != "$owner" ] || [ $((8#${how#* } & 8#022)) -ne 0 ]; then return 1; fi
  done
}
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
  # a node can heartbeat without an o2net connection to a peer; o2quo then fences one side
  f=/sys/kernel/debug/o2net/connected_nodes
  if [ -r "$f" ]; then
    l=$(head -c 4096 "$f" | tr -s '\n\t ' '   ')
    printf 'connected = %s\n' "${l//[![:print:]]/?}"
  else
    echo 'connected ?'
  fi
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
  for u in o2cb.service ocfs2.service pegaprox-ocfs2-san.service pegaprox-ocfs2-gate.service pegaprox-ocfs2-retry.timer fstrim.timer pegaprox-ocfs2-hbwatch.service pegaprox-ocfs2-trim.timer pegaprox-ocfs2-jfence.service pegaprox-ocfs2-vmlock.timer; do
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
  out=$(systemctl list-units --all --no-legend --plain 'pegaprox-ocfs2-fsck@*' 2>/dev/null); rc=$?
  while read -r u l a s x; do
    case $u in pegaprox-ocfs2-fsck@*.service) ;; *) continue ;; esac
    printf 'fsckinst %s %s %s %s\n' "${u//[![:graph:]]/?}" "${l//[![:graph:]]/?}" "${a//[![:graph:]]/?}" "${s//[![:graph:]]/?}"
  done <<< "$out"
  printf 'fsckinst_rc %s\n' "$rc"
  # the maintenance marker is in /run, so a reboot clears it; '?' is a marker whose time
  # cannot be read
  x=-
  if [ -e /run/pegaprox/ocfs2-maint ]; then
    x=
    IFS= read -r x < /run/pegaprox/ocfs2-maint
    case $x in ''|*[!0-9]*) x='?' ;; esac
    [ "${#x}" -le 12 ] || x='?'
  fi
  printf 'hold %s\n' "$x"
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
    head -c 16384 "${d}fs_state" | grep -E '^ *(Device|Volume|Sizes|Features|Cluster|Recovery|Journal|Stats|LocalAlloc|Mount) =>' | head -n 20 | sed 's/^ */= /'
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
  local s n x d dir f c
  for s in /sys/class/iscsi_session/session*; do
    [ -d "$s" ] || continue
    n=${s##*/}; n=${n//[![:graph:]]/?}
    set --
    for x in recovery_tmo state ifacename targetname; do _v "$s/$x"; set -- "$@" "$v"; done
    printf 'session %s %s %s %s %s\n' "$n" "$@"
    # how soon the session notices a path that went silent: a NOP-out after recv_tmo
    # seconds without data, given up after ping_tmo (open-iscsi runs one connection each)
    c=/sys/class/iscsi_connection/connection${n#session}:0
    if [ -d "$c" ]; then
      set --
      for x in recv_tmo ping_tmo; do _v "$c/$x"; set -- "$@" "$v"; done
      printf 'nop %s %s %s\n' "$n" "$@"
    fi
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
# the remote port and node names tell which array a path leads to
_fc() {
  local r n x d
  [ -d /sys/class/fc_remote_ports ] || { echo 'fc 0'; return 0; }
  echo 'fc 1'
  for r in /sys/class/fc_remote_ports/rport-*; do
    [ -d "$r" ] || continue
    n=${r##*/}; n=${n//[![:graph:]]/?}
    set --
    for x in port_state fast_io_fail_tmo dev_loss_tmo port_name node_name; do _v "$r/$x"; set -- "$@" "$v"; done
    printf 'rport %s %s %s %s %s %s\n' "$n" "$@"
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
# every multipath map from sysfs: no command touches the device. wcache: whether the block layer
# passes cache flushes down ("write back") or drops them ("write through"), and FUA
_blockdev() {
  local b n u dev sz dm h s st pm p sd ser l x mm dh ac pr fua
  for b in /sys/block/dm-*; do
    _v "$b/dm/uuid"; u=$v
    case $u in mpath-*) ;; *) continue ;; esac
    n=${b##*/}; n=${n//[![:graph:]]/?}
    _v "$b/dev"; dev=$v; _v "$b/size"; sz=$v; _v "$b/queue/discard_max_bytes"; dm=$v
    printf 'map %s %s %s %s %s\n' "$n" "${u#mpath-}" "$dev" "$sz" "$dm"
    _v "$b/queue/fua"; fua=$v; _t "$b/queue/write_cache"
    printf 'wcache %s %s %s\n' "$n" "$fua" "$v"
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
      # what scsi_dh made of the path: ALUA state and the array's preferred path
      _v "/sys/block/$s/device/dh_state"; dh=$v
      _v "/sys/block/$s/device/access_state"; ac=$v
      _v "/sys/block/$s/device/preferred_path"; pr=$v
      printf 'alua %s %s %s %s %s %s\n' "$n" "$s" "$sd" "$dh" "$ac" "$pr"
      _v "/sys/block/$s/queue/fua"; fua=$v; _t "/sys/block/$s/queue/write_cache"
      printf 'swcache %s %s %s %s\n' "$n" "$s" "$fua" "$v"
    done
  done
  while read -r _ _ mm _; do printf 'mnt %s\n' "${mm//[![:graph:]]/?}"; done < /proc/self/mountinfo
  while read -r x _; do [ "$x" = Filename ] || printf 'swap %s\n' "${x//[![:graph:]]/?}"; done < /proc/swaps
  echo 'done'
}
# the ring buffer, not the journal: a node that logs its firewall to the kernel has a
# journal of millions of kernel lines, and this runs every five minutes
_kmsg() {
  local t b
  # the kernel stamps its lines with cpu_clk, while dmesg dates them from the monotonic clock:
  # on a long-running VM the two drift apart by seconds, so the probe says by how much
  { head -n 12 /sys/kernel/debug/sched/debug 2>/dev/null || true; } |
    awk -F': *' '$1 ~ /^ktime/ { k = $2 } $1 ~ /^cpu_clk/ { c = $2 } END { if (k != "" && c != "") printf "~~kclock %s %s\n", k, c }'
  # MK Dec 2026 - the taint flags and the boot they belong to. A kernel tainted B also has the
  # slab leak lines of ocfs2_dlm counted over its whole ring buffer: a few hundred newer lines
  # push them out of the ones below, while the taint stays until a reboot
  _v /proc/sys/kernel/tainted; t=$v
  _v /proc/sys/kernel/random/boot_id; b=$v
  [[ $t =~ ^[0-9]{1,12}$ ]] || t=-
  [[ $b =~ ^[0-9a-f-]{36}$ ]] || b=-
  printf '~~ktaint %s %s\n' "$t" "$b"
  if [ "$t" != - ] && (( t & %%TAINT_BAD_PAGE%% )); then
    dmesg --time-format iso 2>/dev/null | grep -E -e '%%DLM_SLAB_LEAK%%' |
      awk '{ n++; l = $0 } END { printf "~~kslab %d %s\n", n, substr(l, 1, 400) }'
  fi
  { dmesg --time-format iso 2>/dev/null; printf '~~klog %s\n' "$?"; } |
    grep -E -e '^~~klog ' -e 'o2hb|o2net|o2dlm|o2cb|o2quo|ocfs2|OCFS2|Direct IO failed|beyond end of device|no free slots|I/O error, dev dm-|Buffer I/O error on dev dm-' \
      -e 'Aborting journal on device|JBD2: I/O error when updating journal superblock' \
      -e '[Tt]hin provisioning soft threshold|Space allocation failed write protect|critical space allocation error|Logical unit not supported|ASC=0x(25|27|38) ASCQ=' |
    grep -v -F 'buggy .next function' |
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
# The KEY=value lines of file $1, at most $3 of them. A file over $2 bytes or with more keys
# says "cut" rather than hand over a part that reads like the whole file
_kv() {
  head -c $(($2 + 1)) -- "$1" | awk -v max="$2" -v keys="$3" '
    { n += length($0) + 1; if (n > max) { print "cut"; exit } }
    /^[A-Z][A-Z0-9_]*=/ { if (++k > keys) { print "cut"; exit } print "kv " $0 }'
}
_pp_conf() {
  local f n
  if [ -d /etc/pegaprox/ocfs2 ]; then
    echo 'dir 1'
    for f in /etc/pegaprox/ocfs2/*.conf; do
      [ -f "$f" ] || continue
      n=${f##*/}; printf 'file %s\n' "${n//[![:graph:]]/?}"
      _kv "$f" %%PP_FILE_MAX%% %%PP_KEYS_MAX%%
    done
  else
    echo 'dir 0'
  fi
  # what the fsck unit left of its last run, and how many errors of its own fsck.ocfs2 printed
  # in the log of that run (- where it cannot be read). From the state directory, and where
  # it has none of a datastore, from /var/lib/pegaprox, where node bundles before 13 kept it;
  # each only while root alone can change it
  local l c d seen=' '
  for d in /var/lib/pegaprox-ocfs2/ /var/lib/pegaprox/; do
    _root_only "${d%/}" || continue
    for f in "$d"ocfs2-fsck-*.result; do
      [ -f "$f" ] || continue
      n=${f##*/ocfs2-fsck-}; n=${n%.result}
      case $seen in *" $n "*) continue ;; esac
      seen="$seen$n "
      printf 'result %s\n' "${n//[![:graph:]]/?}"
      _kv "$f" %%RESULT_FILE_MAX%% %%RESULT_KEYS_MAX%%
      l=/var/log/pegaprox/ocfs2-fsck-$n.log
      [ -f "$l" ] || continue
      c=$(grep -c -E -e '%%FSCK_OWN_ERROR%%' -- "$l" 2>/dev/null) || true
      case $c in ''|*[!0-9]*) c=- ;; esac
      printf 'ownerr %s %s\n' "${n//[![:graph:]]/?}" "$c"
    done
  done
  # the logs of the last two runs on this node (the unit keeps the one before as .log.1):
  # what each ran, how it ended and when it was written last, which is its end. A check
  # after a repair replaces the result, not the log of the repair
  local h e k m t w
  for l in /var/log/pegaprox/ocfs2-fsck-*.log /var/log/pegaprox/ocfs2-fsck-*.log.1; do
    [ -f "$l" ] || continue
    n=${l##*/ocfs2-fsck-}
    case $n in *.log.1) k=1; n=${n%.log.1} ;; *) k=0; n=${n%.log} ;; esac
    h=
    IFS= read -r h < "$l" || true
    case $h in
      'fsck.ocfs2 -f -y '*', repair, started '*) m=repair ;;
      'fsck.ocfs2 -f -n '*', check, started '*) m=check ;;
      *) m=- ;;
    esac
    e=-
    while IFS= read -r t; do
      case $t in
        'fsck.ocfs2 ended with exit '*)
          t=${t#fsck.ocfs2 ended with exit }; t=${t%% *}
          if [[ $t =~ ^[0-9]{1,3}$ ]]; then e=$t; fi ;;
        'the unit was stopped while fsck.ocfs2 ran'*) e=stopped ;;
      esac
    done < <(tail -n 2 -- "$l" 2>/dev/null)
    w=$(stat -c %Y -- "$l" 2>/dev/null) || true
    [[ $w =~ ^[0-9]{1,12}$ ]] || w=-
    printf 'fscklog %s %s %s %s %s\n' "${n//[![:graph:]]/?}" "$k" "$m" "$e" "$w"
  done
  return 0
}
# the state file of the heartbeat watch, as it is; the clock is the node's own, to tell a
# watch that stopped writing. A file larger than the section cap is cut, so unknown
_hbwatch() {
  local f=/run/pegaprox-ocfs2/hbwatch
  printf 'clock %s\n' "${EPOCHSECONDS:--}"
  if [ ! -e "$f" ]; then echo 'file 0'; return 0; fi
  echo 'file 1'
  head -c 65536 -- "$f" | sed 's/^/w /'
}
# the states of the nightly trim, from the state directory and, for a datastore it has none
# of, from where node bundles before 13 kept them; each only while root alone can change it
_trim_state() {
  local f n d seen=' '
  local -a at=()
  for d in /var/lib/pegaprox-ocfs2/ocfs2-trim /var/lib/pegaprox/ocfs2-trim; do
    if [ -d "$d" ] && _root_only "$d"; then at+=("$d"); fi
  done
  [ "${#at[@]}" -gt 0 ] || { echo 'dir 0'; return 0; }
  echo 'dir 1'
  for d in "${at[@]}"; do
    for f in "$d"/*.state; do
      [ -f "$f" ] || continue
      n=${f##*/}
      case $seen in *" $n "*) continue ;; esac
      seen="$seen$n "
      printf 'file %s\n' "${n//[![:graph:]]/?}"
      _kv "$f" %%RESULT_FILE_MAX%% %%RESULT_KEYS_MAX%%
    done
  done
}
# the I/O counters of every multipath map: the latency of a map is the change between two
# looks, so boot id and uptime come along to tell a reset counter
_dmstat() {
  local b u n x
  _v /proc/uptime; printf 'up %s\n' "${v%%\?*}"
  _v /proc/sys/kernel/random/boot_id; printf 'boot %s\n' "$v"
  for b in /sys/block/dm-*; do
    _v "$b/dm/uuid"; u=$v
    case $u in mpath-*) ;; *) continue ;; esac
    n=${b##*/}
    x=
    [ -r "$b/stat" ] && read -r x < "$b/stat"
    x=${x//[![:print:]]/?}
    printf 'stat %s %s %s\n' "${n//[![:graph:]]/?}" "${u#mpath-}" "${x:--}"
  done
  echo 'done'
}
# What the next boot starts and whether OCFS2 comes up with it: the pins of
# proxmox-boot-tool, GRUB's default and its environment, and per installed kernel its
# initrd and the OCFS2 modules modinfo resolves
_boot() {
  local r f x g sv nx k n=0 i miss o rc m hit
  r=$(uname -r 2>/dev/null); printf 'running %s\n' "${r//[![:graph:]]/?}"
  for f in next-boot-pin proxmox-boot-pin; do
    x=
    [ -r "/etc/kernel/$f" ] && IFS= read -r x < "/etc/kernel/$f"
    x=${x//[![:graph:]]/?}
    if [ "$f" = next-boot-pin ]; then printf 'nextpin %s\n' "${x:--}"; else printf 'pin %s\n' "${x:--}"; fi
  done
  g=
  for f in /etc/default/grub /etc/default/grub.d/*.cfg; do
    [ -r "$f" ] || continue
    while IFS= read -r x || [ -n "$x" ]; do
      case $x in GRUB_DEFAULT=*) g=${x#GRUB_DEFAULT=} ;; esac
    done < "$f"
  done
  g=${g%"${g##*[![:space:]]}"}
  case $g in
    '"'*'"'|"'"*"'") g=${g:1:${#g}-2} ;;
  esac
  # a menu title has spaces: the answer keeps one word, as grubenv's do
  g=${g//[![:graph:]]/?}
  printf 'grubdefault %s\n' "${g:--}"
  sv=; nx=
  if command -v grub-editenv >/dev/null 2>&1 && [ -e /boot/grub/grubenv ]; then
    while IFS= read -r x; do
      case $x in saved_entry=*) sv=${x#saved_entry=} ;; next_entry=*) nx=${x#next_entry=} ;; esac
    done < <(timeout 5 grub-editenv /boot/grub/grubenv list 2>/dev/null)
  fi
  sv=${sv//[![:graph:]]/?}; nx=${nx//[![:graph:]]/?}
  printf 'grubenv %s %s\n' "${sv:--}" "${nx:--}"
  for f in /boot/vmlinuz-*; do
    [ -e "$f" ] || continue
    n=$((n + 1))
    if [ "$n" -gt %%BOOT_KERNELS_MAX%% ]; then echo 'more'; break; fi
    k=${f##*/vmlinuz-}
    case $k in [0-9]*) ;; *) echo 'oddkernel'; continue ;; esac
    case $k in *[!A-Za-z0-9.+_~-]*) echo 'oddkernel'; continue ;; esac
    [ "${#k}" -le 64 ] || { echo 'oddkernel'; continue; }
    i=0
    [ -e "/boot/initrd.img-$k" ] && i=1
    miss='?'
    if command -v modinfo >/dev/null 2>&1; then
      o=$(timeout 3 modinfo -k "$k" -F filename %%BOOT_MODULES%% 2>/dev/null)
      rc=$?
      # 1 is some module missing; 124 and up the deadline or no modinfo
      if [ "$rc" -lt 124 ]; then
        miss=
        for m in %%BOOT_MODULES%%; do
          hit=0
          while IFS= read -r x; do
            x=${x##*/}; x=${x%%.ko*}
            [ "$x" = "$m" ] && hit=1
          done <<< "$o"
          [ "$hit" = 1 ] || miss="$miss,$m"
        done
        miss=${miss#,}
        miss=${miss:--}
      fi
    fi
    printf 'kernel %s %s %s\n' "$k" "$i" "$miss"
  done
  echo 'done'
}
# What dm-multipath runs, as the kernel table has it, next to what multipathd says of maps,
# paths and the device entries that apply to them
_mp_policy() {
  command -v multipathd >/dev/null 2>&1 || return 69
  command -v dmsetup >/dev/null 2>&1 || return 69
  if [ "$(systemctl is-active multipathd 2>/dev/null)" != active ]; then echo 'running 0'; return 0; fi
  echo 'running 1'
  dmsetup table --target multipath 2>/dev/null | sed 's/^/t /'
  printf 't_rc %s\n' "${PIPESTATUS[0]}"
  multipathd show maps raw format '%n|%w|%F|%1|%h' 2>/dev/null | sed 's/^/m /'
  printf 'm_rc %s\n' "${PIPESTATUS[0]}"
  multipathd show paths raw format '%w|%d|%D|%p|%c|%t' 2>/dev/null | sed 's/^/p /'
  printf 'p_rc %s\n' "${PIPESTATUS[0]}"
  { multipathd show config local 2>/dev/null || multipathd show config 2>/dev/null; } | awk '
    /^devices[ \t]*\{/ { s = "d"; next }
    /^multipaths[ \t]*\{/ { s = "w"; next }
    s != "" && /^\}/ { s = ""; next }
    s != "" && /^\t(device|multipath)[ \t]*\{/ { n++; next }
    s != "" && /^\t\}/ { next }
    s != "" && /^\t\t[a-z_]+[ \t]/ { k = $1; sub(/^\t\t[a-z_]+[ \t]+/, ""); print "c", s, n, k, $0 }'
  printf 'c_rc %s\n' "${PIPESTATUS[0]}"
}
_ip4() {
  [[ $1 =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]]
}
# the smallest MTU below an interface: bridge ports, bond slaves, a VLAN's parent
_mtu_low() {
  local todo=$1 next d l k min=-
  for k in 1 2 3; do
    next=
    for d in $todo; do
      for l in /sys/class/net/"$d"/lower_*; do
        [ -e "$l" ] || continue
        l=${l##*/lower_}
        case $l in ''|*[!A-Za-z0-9._@:-]*) continue ;; esac
        _v "/sys/class/net/$l/mtu"
        case $v in *[!0-9]*) continue ;; esac
        if [ "$min" = - ] || [ "$v" -lt "$min" ]; then min=$v; fi
        next="$next $l"
      done
    done
    [ -n "$next" ] || break
    todo=$next
  done
  echo "$min"
}
# one small ping, one of the full size with fragmentation forbidden
_ping2() {
  local a b=-
  ping -n -q -c 1 -W 1 -s 56 "$1" >/dev/null 2>&1
  a=$?
  if [ "$2" -gt 28 ]; then
    ping -n -q -c 1 -W 1 -M 'do' -s $(($2 - 28)) "$1" >/dev/null 2>&1
    b=$?
  fi
  printf 'ping %s %s %s\n' "$1" "$a" "$b"
}
# The MTU towards every iSCSI portal and every o2net peer: what the route and the
# interfaces below it allow, and whether a frame of that size gets through
_mtu() {
  command -v ip >/dev/null 2>&1 || return 69
  local c s a l dsts=' ' n=0 r k dev src route mtu low eff x j=0
  local -a w ips effs
  for c in /sys/class/iscsi_connection/connection*; do
    [ -d "$c" ] || continue
    s=${c##*/connection}; s=${s%%:*}
    case $s in ''|*[!0-9]*) continue ;; esac
    _v "$c/persistent_address"; a=$v
    _ip4 "$a" || continue
    printf 'conn session%s %s\n' "$s" "$a"
    case $dsts in *" $a "*) continue ;; esac
    if [ "$n" -ge %%MTU_DESTS_MAX%% ]; then echo 'more'; continue; fi
    dsts="$dsts$a "; n=$((n + 1))
  done
  for c in /sys/kernel/config/cluster/*/node/*/; do
    [ -d "$c" ] || continue
    _v "${c}ipv4_address"; a=$v
    _v "${c}local"; l=$v
    _ip4 "$a" || continue
    printf 'o2net %s %s\n' "$a" "$l"
    [ "$l" = 1 ] && continue
    case $dsts in *" $a "*) continue ;; esac
    if [ "$n" -ge %%MTU_DESTS_MAX%% ]; then echo 'more'; continue; fi
    dsts="$dsts$a "; n=$((n + 1))
  done
  for a in $dsts; do
    r=$(timeout 2 ip -o -4 route get "$a" 2>/dev/null)
    read -r -a w <<< "$r"
    dev=-; src=-; route=-; k=0
    while [ "$k" -lt "${#w[@]}" ]; do
      case ${w[$k]} in
        dev) dev=${w[$((k + 1))]:--} ;;
        src) src=${w[$((k + 1))]:--} ;;
        mtu) if [ "${w[$((k + 1))]:-}" = lock ]; then k=$((k + 1)); fi
             route=${w[$((k + 1))]:--} ;;
      esac
      k=$((k + 1))
    done
    case $dev in -|*[!A-Za-z0-9._@:-]*) printf 'dst %s none\n' "$a"; continue ;; esac
    if [ "${#dev}" -gt 15 ]; then printf 'dst %s none\n' "$a"; continue; fi
    case $route in ''|*[!0-9]*) route=- ;; esac
    _ip4 "$src" || src=-
    _v "/sys/class/net/$dev/mtu"; mtu=$v
    case $mtu in *[!0-9]*) mtu=- ;; esac
    low=$(_mtu_low "$dev")
    printf 'dst %s dev %s mtu %s route %s lower %s src %s\n' "$a" "$dev" "$mtu" "$route" "$low" "$src"
    eff=-
    for x in "$mtu" "$route" "$low"; do
      case $x in -|*[!0-9]*) continue ;; esac
      if [ "$eff" = - ] || [ "$x" -lt "$eff" ]; then eff=$x; fi
    done
    if [ "$eff" != - ]; then ips+=("$a"); effs+=("$eff"); fi
  done
  if ! command -v ping >/dev/null 2>&1; then echo 'ping -'; return 0; fi
  for k in "${!ips[@]}"; do
    _ping2 "${ips[$k]}" "${effs[$k]}" &
    j=$((j + 1))
    if [ "$j" -ge 16 ]; then wait; j=0; fi
  done
  wait
}
# Lock waits of every OCFS2 on the node (locking_state, read by LOCKSTATE_AWK up to a byte
# budget for all of them together) and the state of each DLM domain
_locks() {
  local d u f k fs=- now left used=0 line t n
  if grep -qs ' /sys/kernel/debug debugfs ' /proc/self/mounts; then echo 'debugfs 1'; else echo 'debugfs 0'; fi
  # without CONFIG_OCFS2_FS_STATS every wait reads 0, which is no "nobody waits"
  k=$(uname -r 2>/dev/null)
  case $k in
    ''|*[!A-Za-z0-9.+_~-]*) ;;
    *) if [ -r "/boot/config-$k" ]; then
         if grep -qs '^CONFIG_OCFS2_FS_STATS=y' "/boot/config-$k"; then fs=1; else fs=0; fi
       fi ;;
  esac
  printf 'fs_stats %s\n' "$fs"
  now=${EPOCHREALTIME//[!0-9]/}
  printf 'now %s\n' "${now:--}"
  if [ -d /sys/kernel/debug/ocfs2 ]; then
    echo 'ocfs2 1'
    for d in /sys/kernel/debug/ocfs2/*/; do
      f=${d}locking_state
      [ -r "$f" ] || continue
      u=${d%/}; u=${u##*/}
      printf 'fs %s\n' "${u//[![:graph:]]/?}"
      left=$((%%LOCKS_READ_MAX%% - used))
      if [ "$left" -le 0 ]; then echo 'over'; continue; fi
      while IFS= read -r line; do
        case $line in
          'end '*) k=${line#end }
                   case $k in ''|*[!0-9]*) ;; *) used=$((used + k)) ;; esac ;;
        esac
        printf '%s\n' "$line"
      done < <(head -c $((left + 1)) -- "$f" | awk -v now="${now:-0}" -v lim="$left" -v top=%%LOCK_WAITERS_MAX%% -v tops=%%LOCK_SLOW_MAX%% '%%LOCKSTATE_AWK%%')
    done
  else
    echo 'ocfs2 0'
  fi
  # MK Dec 2026 - the lock domains OCFS2 tools keep in dlmfs while they run, and whether one
  # runs, asked before and after: a domain no tool holds is one a tool left that did not end.
  # The brackets keep the names of those tools apart from the commands that write, which
  # this script is checked never to hold
  t=0
  pgrep -x '[t]unefs\.ocfs2|[f]sck\.ocfs2|[m]kfs\.ocfs2' >/dev/null 2>&1 && t=1
  if [ -d /dlm/ ]; then
    for d in /dlm/*/; do
      u=${d%/}; u=${u##*/}
      [[ $u =~ ^[0-9A-Fa-f]{32}$ ]] || continue
      n=0
      for f in "$d"* "$d".[!.]* "$d"..?*; do [ -e "$f" ] && n=$((n + 1)); done
      printf 'dlmfs %s %s\n' "$u" "$n"
    done
  fi
  pgrep -x '[t]unefs\.ocfs2|[f]sck\.ocfs2|[m]kfs\.ocfs2' >/dev/null 2>&1 && t=1
  printf 'ocfs2tool %s\n' "$t"
  [ -d /sys/kernel/debug/o2dlm ] || return 0
  for d in /sys/kernel/debug/o2dlm/*/; do
    u=${d%/}; u=${u##*/}
    case $u in *[!0-9A-Fa-f]*) continue ;; esac
    [ "${#u}" -eq 32 ] || continue
    [ -r "${d}dlm_state" ] || continue
    printf 'dlm %s\n' "$u"
    head -c 16384 "${d}dlm_state" | grep -E '^(Domain|Thread Pid|Domain Map|Live Map|Lock Resources|Lists|Dead Node|Recovery Pid|Recovery Map):' | sed 's/^/= /'
  done
}
# The label of each heartbeat region the kernel runs, read from its device, for the label
# numbers PegaProx keeps. A region without a device, or whose writes lag, is only named
_hb_labels() {
  local c r u dev e
  command -v mounted.ocfs2 >/dev/null 2>&1 || return 69
  for c in /sys/kernel/config/cluster/*/; do
    [ -d "$c" ] || continue
    for r in "$c"heartbeat/*/; do
      [ -d "$r" ] || continue
      u=${r%/}; u=${u##*/}
      [[ $u =~ ^[0-9A-Fa-f]{32}$ ]] || continue
      _v "${r}dev"; dev=$v
      _v "/sys/kernel/debug/o2hb/$u/elapsed_time_in_ms"; e=$v
      if [[ ! $dev =~ ^dm-[0-9]{1,6}$ ]] || [[ ! $e =~ ^[0-9]{1,9}$ ]] || [ "$e" -ge %%HB_LABEL_FRESH_MS%% ]; then
        printf 'skip %s\n' "$u"
        continue
      fi
      printf 'region %s %s\n' "$u" "$dev"
      _bnd scan 5 mounted.ocfs2 -d "/dev/$dev"
    done
  done
}
# The qcow2 and raw files of each OCFS2 mount with their length, for the images that still grow
# at their end: images/<vmid>/ right under the mount or one directory below it, where a storage
# path may point. A name findmnt had to escape is not walked
_img_ls() {
  find "$1" -mindepth 3 -maxdepth 4 -type f -path '*/images/*' \( -name '*.qcow2' -o -name '*.raw' \) -printf '%s %P\n'
}
_images() {
  command -v findmnt >/dev/null 2>&1 || return 69
  local out rc t s f o m n=0 stop=$((SECONDS + 25))
  out=$(findmnt -rn -o TARGET,SOURCE,FSTYPE,OPTIONS,MAJ:MIN 2>/dev/null); rc=$?
  [ "$rc" -eq 0 ] || return "$rc"
  while IFS=' ' read -r t s f o m; do
    [ "$f" = ocfs2 ] || continue
    case $t in *\\*) continue ;; esac
    n=$((n + 1))
    if [ "$n" -gt 64 ]; then echo more; break; fi
    printf 'mount %s\n' "$t"
    if [ "$SECONDS" -lt "$stop" ]; then _bnd img 10 _img_ls "$t"; else echo 'img late'; fi
  done <<< "$out"
  printf 'walked %s\n' "$n"
}
# MK Dec 2026 - the werror and rerror each QEMU on the node was started with, per drive, from its
# command line: Proxmox VE writes them into the config of a running VM at once, and the device
# keeps what it was started with until the VM is stopped and started. The config alone made a
# guest look as if it paused on an I/O error that it would have been handed. The process is
# the VM's only where its command line names that VM id; a drive plugged in later is not on it
_qemu() {
  local f v pid n=0
  [ -d /run/qemu-server/ ] || return 0
  for f in /run/qemu-server/*.pid; do
    [ -f "$f" ] || continue
    v=${f##*/}
    v=${v%.pid}
    [[ $v =~ ^[1-9][0-9]{0,8}$ ]] || continue
    n=$((n + 1))
    if [ "$n" -gt %%QEMU_MAX%% ]; then echo 'more'; break; fi
    pid=
    IFS= read -r pid < "$f" 2>/dev/null || true
    [[ $pid =~ ^[1-9][0-9]{0,9}$ ]] || continue
    [ -r "/proc/$pid/cmdline" ] || continue
    head -c 262144 -- "/proc/$pid/cmdline" 2>/dev/null | tr '\000' '\n' | awk -v vmid="$v" '%%QEMU_AWK%%'
  done
  return 0
}
# MK Dec 2026 - the journal fence of the node: the lines of its switch file as the fence reads
# them (one more than it takes), the marker it leaves when it fenced the node, and the boot the
# node runs now, which tells a fence of this boot (one that did not take) from an earlier one
_jfence() {
  local d=/var/lib/pegaprox-ocfs2/ f=/etc/pegaprox/ocfs2/jfence l n=0
  _v /proc/sys/kernel/random/boot_id
  [[ $v =~ ^[0-9a-f-]{36}$ ]] || v=-
  printf 'boot %s\n' "$v"
  if [ -f "$f" ] && [ ! -L "$f" ]; then
    echo 'switch 1'
    while IFS= read -r l || [ -n "$l" ]; do
      n=$((n + 1))
      [ "$n" -le %%JFENCE_LINES%% ] || break
      l=${l:0:200}
      printf 's %s\n' "${l//[![:print:]]/?}"
    done < "$f"
  else
    echo 'switch 0'
  fi
  if [ -f "${d}ocfs2-jfence.marker" ] && [ ! -L "${d}ocfs2-jfence.marker" ] && _root_only "${d%/}"; then
    echo 'marker 1'
    _kv "${d}ocfs2-jfence.marker" %%RESULT_FILE_MAX%% %%RESULT_KEYS_MAX%%
  else
    echo 'marker 0'
  fi
  echo 'done'
}
# MK Dec 2026 - the VM start guard of the node: its switch file as the guard reads it (one line
# more than it takes), the state each holder keeps (only from a directory that root alone can
# change) and whether its process still runs, and the QEMUs that run here, each with the time
# its pid file was written, which is when it started
_vmlock() {
  local d=/run/pegaprox-ocfs2/vmlock f=/etc/pegaprox/ocfs2/vmlock l n=0 v pid t
  if [ -f "$f" ] && [ ! -L "$f" ]; then
    echo 'switch 1'
    while IFS= read -r l || [ -n "$l" ]; do
      n=$((n + 1))
      [ "$n" -le %%VMLOCK_LINES%% ] || break
      l=${l:0:200}
      printf 's %s\n' "${l//[![:print:]]/?}"
    done < "$f"
  else
    echo 'switch 0'
  fi
  t=$(date +%s 2>/dev/null) || t=
  [[ $t =~ ^[0-9]{1,12}$ ]] || t=-
  printf 'now %s\n' "$t"
  # the snippet the hookscript names, the same as the one of the node scripts (node bundle 16)
  f=/var/lib/pegaprox-ocfs2/hookscripts/snippets/pegaprox-ocfs2-vmlock.sh
  if [ ! -e "$f" ] && [ ! -L "$f" ]; then
    echo 'snippet missing'
  elif [ -f "$f" ] && [ ! -L "$f" ] && [ -x "$f" ] &&
      [ "$(sha256sum < "$f" 2>/dev/null)" = "$(sha256sum < /usr/lib/pegaprox/pegaprox-ocfs2-vmlock.sh 2>/dev/null)" ]; then
    echo 'snippet ok'
  else
    echo 'snippet differs'
  fi
  n=0
  if [ -d "$d" ] && _root_only "$d"; then
    for f in "$d"/*.state; do
      if [ ! -f "$f" ] || [ -L "$f" ]; then continue; fi
      v=${f##*/}; v=${v%.state}
      [[ $v =~ ^[1-9][0-9]{0,8}$ ]] || continue
      n=$((n + 1))
      if [ "$n" -gt %%QEMU_MAX%% ]; then echo 'more'; break; fi
      pid=$(sed -n 's/^PID=\([0-9]\{1,10\}\)$/\1/p' "$f" 2>/dev/null | head -n 1)
      if [ -n "$pid" ] && [ -d "/proc/$pid" ]; then printf 'holder %s 1\n' "$v"; else printf 'holder %s 0\n' "$v"; fi
      _kv "$f" %%RESULT_FILE_MAX%% %%RESULT_KEYS_MAX%%
    done
  fi
  n=0
  for f in /run/qemu-server/*.pid; do
    [ -f "$f" ] || continue
    v=${f##*/}; v=${v%.pid}
    [[ $v =~ ^[1-9][0-9]{0,8}$ ]] || continue
    pid=
    IFS= read -r pid < "$f" 2>/dev/null || true
    [[ $pid =~ ^[1-9][0-9]{0,9}$ ]] || continue
    [ -r "/proc/$pid/cmdline" ] || continue
    head -c 262144 -- "/proc/$pid/cmdline" 2>/dev/null | tr '\000' '\n' |
      awk -v v="$v" 'p == "-id" && $0 == v { f = 1 } { p = $0 } END { exit !f }' || continue
    n=$((n + 1))
    if [ "$n" -gt %%QEMU_MAX%% ]; then echo 'runmore'; break; fi
    t=$(find "$f" -maxdepth 0 -printf '%T@' 2>/dev/null) || t=
    t=${t%%.*}
    [[ $t =~ ^[0-9]{1,12}$ ]] || t=-
    printf 'run %s %s\n' "$v" "$t"
  done
  echo 'done'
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


def _filled(text):
    """The script text with its constants in: the bash reads the same numbers as the parser."""
    for key, val in (('PP_FILE_MAX', PP_FILE_MAX), ('PP_KEYS_MAX', PP_KEYS_MAX),
                     ('RESULT_FILE_MAX', RESULT_FILE_MAX), ('RESULT_KEYS_MAX', RESULT_KEYS_MAX),
                     ('BOOT_KERNELS_MAX', BOOT_KERNELS_MAX), ('BOOT_MODULES', ' '.join(BOOT_MODULES)),
                     ('MTU_DESTS_MAX', MTU_DESTS_MAX), ('LOCKS_READ_MAX', LOCKS_READ_MAX),
                     ('LOCK_WAITERS_MAX', LOCK_WAITERS_MAX), ('LOCK_SLOW_MAX', LOCK_SLOW_MAX),
                     ('HB_LABEL_FRESH_MS', HB_LABEL_FRESH_MS), ('QEMU_MAX', QEMU_MAX),
                     ('TAINT_BAD_PAGE', TAINT_BAD_PAGE), ('DLM_SLAB_LEAK', DLM_SLAB_LEAK),
                     ('JFENCE_LINES', JFENCE_LINES + 1), ('VMLOCK_LINES', VMLOCK_LINES + 1),
                     ('FSCK_OWN_ERROR', FSCK_OWN_ERROR),
                     ('LOCKSTATE_AWK', LOCKSTATE_AWK), ('QEMU_AWK', QEMU_AWK)):
        text = text.replace(f'%%{key}%%', str(val))
    left = re.search(r'%%[A-Z_]+%%', text)
    if left:
        raise ValueError(f'{left.group(0)} has no value in the probe script')
    return text


_HEALTH_FUNCS = _filled(_HEALTH_FUNCS)


def _functions(text):
    return re.findall(r'^(_[a-z0-9_]+)\(\) \{', text, re.M)


def _script(sections, funcs, header, sentinel, timeout):
    names = _functions(_FRAME) + _functions(funcs)
    body = [_FRAME, funcs, 'export -f ' + ' '.join(n for n in names if n not in ('_cap', '_sec')),
            f'PP_STOP={timeout - BUDGET_MARGIN}', f'PP_MIN={SECTION_MIN}', f"echo '{header}'"]
    for name, secs, cap, fn in sections:
        body.append(f'_sec {name} {secs} {cap} {fn}')
    body.append(f"echo '{sentinel}'")
    return '\n'.join(body) + '\n'


HEALTH_SCRIPT = _script(_HEALTH_SECTIONS, _HEALTH_FUNCS, HEADER, SENTINEL, HEALTH_TIMEOUT)
FULL_SCRIPT = _script(_HEALTH_SECTIONS + _FULL_SECTIONS, _HEALTH_FUNCS + _FULL_FUNCS, HEADER, SENTINEL,
                      FULL_TIMEOUT)


# ---------------------------------------------------------------------------
# the frame of an answer
# ---------------------------------------------------------------------------

def split_answer(out, header=HEADER, sentinel=SENTINEL):
    """(sections, error) of a framed answer. sections: {name: {'state', 'rc', 'lines'}} with
    state 'ok', 'absent', 'timeout', 'skipped', 'failed' or 'cut'; error is None, or why the
    answer as a whole cannot be read (then sections is empty).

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
                                else 'timeout' if rc in RC_TIMEOUT
                                else 'skipped' if rc == RC_SKIPPED else 'failed')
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
            'skipped': 'the probe had no time left for this part',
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


def _big(text):
    # counters that run for the uptime of a node: nanoseconds of lock time, a clock in us
    if not isinstance(text, str) or not re.match(r'^[0-9]{1,20}\Z', text):
        raise _Odd(f'not a counter: {str(text)[:40]!r}')
    return int(text)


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
           livenodes=None, connected=None, regions={})
def parse_o2hb(sec):
    """debugfs (bool, mounted), available (bool, the o2hb directory is there), live_regions,
    quorum_regions, failed_regions (sorted region numbers, None when the file could not be
    read), livenodes (o2cb node numbers), connected (the node numbers o2net has a connection
    to, None when not readable: older kernels lack the file), regions {UUID: {'num' int|None,
    'elapsed_ms' int|None, 'pinned' int|None, 'livenodes' [int]}}.

    A region number is the node's own: the same region can have another number on the next
    node, so regions are matched by UUID and mapped through regions[UUID]['num']. pinned 1 is
    a region the kernel keeps while there are mounts and 3 or fewer quorum regions; o2cb's
    remove-heartbeat then exits 0 and changes nothing in the kernel."""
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
        m = re.match(r'^connected( = (.*)| \?)\Z', line)
        if m:
            if 'connected' in got:
                raise _Odd('twice')
            got['connected'] = None if m.group(2) is None else _int_list(m.group(2), 254)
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


@_defaults(units={}, instances={}, instances_known=False, fsck_units={}, fsck_known=False, dropins={}, sysctl={},
           fstrim_last=None, hold=None, hold_marker=None)
def parse_units(sec):
    """units {unit: {'enabled' str|None, 'active' str|None}} for every unit in UNITS (None:
    systemctl gave no answer, the unit file most likely does not exist), instances
    {storeid: {'unit', 'load', 'active', 'sub', 'enabled'}} of pegaprox-ocfs2@, instances_known
    (bool: systemctl listed them), fsck_units {storeid: {'unit', 'load', 'active', 'sub'}} of
    pegaprox-ocfs2-fsck@ and fsck_known the same way, dropins {'o2cb' bool, 'ocfs2' bool},
    sysctl {'panic_on_oops' int|None, 'panic' int|None}, fstrim_last (str|None).

    hold_marker: True while the node holds the maintenance marker /run/pegaprox/ocfs2-maint
    (it left its domain), False without it, None when the answer did not say - unknown, as
    it is for an answer of an older probe. hold: the epoch the marker carries, None for no
    marker or one whose time cannot be read."""
    lines, bad = _body(sec, parse_units.defaults)
    if bad:
        return bad
    units, inst, fsck, drop, sysctl, fstrim, inst_rc, fsck_rc = {}, {}, {}, {}, {}, None, None, None
    hold, marker = None, None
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
        elif parts[0] == 'fsckinst' and len(parts) == 5:
            m = re.match(r'^pegaprox-ocfs2-fsck@(.+)\.service\Z', parts[1])
            if not m or not _STOREID.match(m.group(1)):
                raise _Odd('fsck unit')
            fsck[m.group(1)] = {'unit': parts[1], 'load': parts[2][:32], 'active': parts[3][:32],
                                'sub': parts[4][:32]}
        elif parts[0] == 'fsckinst_rc' and len(parts) == 2 and fsck_rc is None:
            fsck_rc = _int(parts[1])
        elif parts[0] == 'hold' and len(parts) == 2 and marker is None:
            marker = parts[1] != '-'
            hold = None if parts[1] in ('-', '?') else _int(parts[1], 0, 10 ** 12)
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
    return _blank('ok', units=units, instances=inst, instances_known=inst_rc == 0, fsck_units=fsck,
                  fsck_known=fsck_rc == 0, dropins=drop, sysctl=sysctl, fstrim_last=fstrim, hold=hold,
                  hold_marker=marker)


def mount_options(opts):
    """{'list' [str], 'read_only' bool, 'localalloc_mb' int|None, 'errors' str|None,
    'heartbeat' str|None, 'cluster_stack' str|None, 'barrier' bool} of a findmnt OPTIONS
    string. OCFS2 shows barrier=1 only when it is set: without it a mount runs with none."""
    items = [o for o in opts.split(',') if o]
    kv = {}
    for o in items:
        k, sep, v = o.partition('=')
        if sep:
            kv[k] = v
    la = kv.get('localalloc')
    bar = kv.get('barrier')
    return {'list': items, 'read_only': 'ro' in items,
            'localalloc_mb': int(la) if la and _INT.match(la) else None,
            'errors': kv.get('errors'), 'heartbeat': kv.get('heartbeat'),
            'cluster_stack': kv.get('cluster_stack'),
            'barrier': bool(bar and _INT.match(bar) and int(bar) != 0)}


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


def _features(fields):
    """{'compat', 'incompat', 'ro_compat' int|None, 'refcount', 'unwritten' bool|None} of the
    fs_state Features line; a value that is no hex number stays None, and so does what
    follows from it."""
    def num(key):
        v = fields.get(key)
        return int(v, 16) if v and re.match(r'^0x[0-9A-Fa-f]{1,8}\Z', v) else None
    inc, ro = num('Incompat'), num('ROcompat')
    return {'compat': num('Compat'), 'incompat': inc, 'ro_compat': ro,
            'refcount': None if inc is None else bool(inc & INCOMPAT_REFCOUNT),
            'unwritten': None if ro is None else bool(ro & ROCOMPAT_UNWRITTEN)}


@_defaults(debugfs=None, available=None, volumes={})
def parse_fs_state(sec):
    """debugfs (bool), available (bool: OCFS2 has a debugfs directory, it is loaded),
    volumes {UUID: {'device' maj:min, 'label', 'block_size', 'cluster_size',
    'recovery_nodes' [int] (nodes being recovered, [] for none), 'la_state', 'la_size_bits',
    'la_default_bits', 'la_win_moves', 'local_allocs', 'global_allocs' int|None, 'features'
    (see _features; None when the line was not there)}}. reflink needs refcount, fallocate
    without written zeros needs unwritten."""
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
                                        'la_win_moves': None, 'local_allocs': None, 'global_allocs': None,
                                        'features': None}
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
            elif key == 'Features':
                cur['features'] = _features(f)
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
    """sessions {'sessionN': {'recovery_tmo' int|None, 'recv_tmo', 'ping_tmo' (the NOP-out
    interval and timeout of its connection, int|None: None when not told, 0 is off), 'state',
    'iface', 'target' str|None, 'devices' [sdX]}}, iface_dirs {path: bool}, ifaces {path:
    [file names]} (anything but 'default' there is an iSCSI interface record of its own)."""
    lines, bad = _body(sec, parse_iscsi_sys.defaults)
    if bad:
        return bad
    sessions, dirs, ifaces = {}, {}, {}
    for line in lines:
        parts = line.split(' ')
        if parts[0] == 'session' and len(parts) == 6 and _SID.match(parts[1]):
            sessions[parts[1]] = {'recovery_tmo': _opt_int(parts[2], 0, 10 ** 6),
                                  'recv_tmo': None, 'ping_tmo': None,
                                  'state': None if parts[3] == '-' else parts[3][:32],
                                  'iface': None if parts[4] == '-' else parts[4][:64],
                                  'target': parts[5] if _IQN.match(parts[5]) else None,
                                  'devices': []}
        elif parts[0] == 'nop' and len(parts) == 4 and parts[1] in sessions:
            sessions[parts[1]].update(recv_tmo=_opt_int(parts[2], 0, 10 ** 6), ping_tmo=_opt_int(parts[3], 0, 10 ** 6))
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


_WWN = re.compile(r'^0x[0-9a-f]{16}\Z')


@_defaults(available=None, rports={})
def parse_fc(sec):
    """available (bool, the FC transport class is loaded), rports {name: {'port_state',
    'fast_io_fail_tmo' int|None ('off'), 'dev_loss_tmo' int|None, 'port_name', 'node_name'
    (0x and 16 hex digits, None when it is not that), 'devices' [sdX]}}. Paths whose remote
    ports share a node name lead to one array."""
    lines, bad = _body(sec, parse_fc.defaults)
    if bad:
        return bad
    available, rports = None, {}
    for line in lines:
        parts = line.split(' ')
        if parts[0] == 'fc' and len(parts) == 2 and parts[1] in '01' and available is None:
            available = parts[1] == '1'
        elif parts[0] == 'rport' and len(parts) == 7 and _RPORT.match(parts[1]):
            rports[parts[1]] = {'port_state': parts[2].replace('?', ' ')[:32],
                                'fast_io_fail_tmo': _tmo(parts[3]), 'dev_loss_tmo': _tmo(parts[4]),
                                'port_name': parts[5] if _WWN.match(parts[5]) else None,
                                'node_name': parts[6] if _WWN.match(parts[6]) else None,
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


_ACCESS = re.compile(r'^[a-z/-]{1,32}\Z')


@_defaults(maps={}, mounted=[], swaps=[])
def parse_blockdev(sec):
    """maps {wwid: {'dm' dm-N, 'maj_min', 'size_bytes' int|None, 'discard_max_bytes' int|None,
    'write_cache' str|None, 'fua' int|None, 'holders' [name], 'slaves' [{'name', 'state',
    'provisioning_mode', 'vendor', 'model', 'serial', 'dev_t', 'dh_state', 'access_state',
    'preferred', 'write_cache', 'fua'}]}} of every multipath map, read from sysfs; mounted
    [maj:min] of every mount; swaps [device]. dh_state is the device handler ('alua', 'rdac',
    'detached'), access_state the ALUA state of the path ('active/optimized',
    'active/non-optimized', 'standby', ...), preferred the array's preferred path bit;
    write_cache what the block layer makes of the device's cache ('write back' passes cache
    flushes down, 'write through' drops them), fua whether it takes FUA writes; all None
    where sysfs has no such file."""
    lines, bad = _body(sec, parse_blockdev.defaults)
    if bad:
        return bad
    maps, by_dm, mounted, swaps, done, cached = {}, {}, set(), [], False, set()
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
                'discard_max_bytes': _opt_int(parts[5]), 'write_cache': None, 'fua': None, 'holders': [],
                'slaves': []}
        elif kind == 'holder' and len(parts) == 3 and parts[1] in by_dm:
            by_dm[parts[1]]['holders'].append(parts[2][:64])
        elif kind == 'slave' and len(parts) == 5 and parts[1] in by_dm and _BLK.match(parts[2]):
            by_dm[parts[1]]['slaves'].append({
                'name': parts[2], 'state': None if parts[3] == '-' else parts[3][:32],
                'provisioning_mode': None if parts[4] == '-' else parts[4][:32],
                'vendor': None, 'model': None, 'serial': None, 'dev_t': None, 'dh_state': None,
                'access_state': None, 'preferred': None, 'write_cache': None, 'fua': None})
        elif kind in ('vendor', 'model', 'serial') and len(parts) >= 4 and parts[1] in by_dm:
            slave = next((s for s in by_dm[parts[1]]['slaves'] if s['name'] == parts[2]), None)
            if slave is None:
                raise _Odd(kind)
            val = ' '.join(parts[3:]).strip()
            slave[kind] = None if val in ('', '-') else val[:64]
        elif kind == 'alua' and len(parts) == 7 and parts[1] in by_dm:
            slave = next((s for s in by_dm[parts[1]]['slaves'] if s['name'] == parts[2]), None)
            if slave is None or not (parts[3] == '-' or _MAJMIN.match(parts[3])):
                raise _Odd('alua')
            if parts[5] != '-' and not _ACCESS.match(parts[5]):
                raise _Odd('access state')
            slave['dev_t'] = None if parts[3] == '-' else parts[3]
            slave['dh_state'] = None if parts[4] == '-' else parts[4][:16]
            slave['access_state'] = None if parts[5] == '-' else parts[5]
            slave['preferred'] = None if parts[6] == '-' else _int(parts[6], 0, 1)
        elif kind == 'wcache' and len(parts) >= 4 and parts[1] in by_dm:
            if parts[1] in cached:
                raise _Odd('wcache')
            cached.add(parts[1])
            by_dm[parts[1]]['write_cache'], by_dm[parts[1]]['fua'] = _write_cache(parts[3:]), _flag01(parts[2])
        elif kind == 'swcache' and len(parts) >= 5 and parts[1] in by_dm:
            slave = next((s for s in by_dm[parts[1]]['slaves'] if s['name'] == parts[2]), None)
            if slave is None:
                raise _Odd('swcache')
            slave['write_cache'], slave['fua'] = _write_cache(parts[4:]), _flag01(parts[3])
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


# what sysfs writes into queue/write_cache; anything else is read as not known
WRITE_CACHES = ('write back', 'write through')


def _write_cache(words):
    text = ' '.join(words).strip()
    return text if text in WRITE_CACHES else None


def _flag01(text):
    return int(text) if text in ('0', '1') else None


# the newest kernel lines _kmsg keeps (tail -n 301, its end line with them). When it kept that
# many, older ones may have dropped, and a count over them covers only the time they span
KMSG_KEEP = 300
_KCLOCK = re.compile(r'^~~kclock ([0-9]{1,15}(?:\.[0-9]{1,9})?) ([0-9]{1,15}(?:\.[0-9]{1,9})?)\Z')
_ISO_HEAD = re.compile(r'^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})([,.][0-9]+)?([+-][0-9]{2}:?[0-9]{2})(?= |\Z)')
# drift below this is left alone: a line keeps the time dmesg gave it
_KCLOCK_MIN_S = 0.5
_KTAINT = re.compile(r'^~~ktaint ([0-9]{1,12}|-) ([0-9a-f-]{36}|-)\Z')
_KSLAB = re.compile(r'^~~kslab ([0-9]{1,9})(?: (.{0,400}))?\Z')


def _shifted(line, secs):
    """`line` with the dmesg time at its start moved by `secs`, in the same form; as it is
    when it starts with no time."""
    m = _ISO_HEAD.match(line)
    if not m:
        return line
    try:
        at = datetime.datetime.strptime(m.group(1) + m.group(3).replace(':', ''), '%Y-%m-%dT%H:%M:%S%z')
    except ValueError:
        return line
    frac = int((m.group(2) or ',0')[1:7].ljust(6, '0')) / 1e6
    t = at + datetime.timedelta(seconds=frac + secs)
    stamp = t.strftime('%Y-%m-%dT%H:%M:%S') + f',{t.microsecond:06d}' + m.group(3)
    return stamp + line[m.end():]


@_defaults(lines=[], counts={}, last={}, clock_drift_s=None, full=False, tainted=None, boot_id=None, slab=None)
def parse_kmsg(sec):
    """lines [str] (the filtered kernel messages, oldest first, at most KMSG_KEEP), counts {kind:
    int} and last {kind: line} for every kind of KMSG_KINDS. clock_drift_s: how far dmesg's
    times run early (ktime minus cpu_clk), None where the node did not say; from half a second
    on, the times of the lines are put right by it. full: the probe kept KMSG_KEEP lines, so
    older ones may be gone. tainted (the taint flags of the kernel, int) and boot_id, None
    where the node did not say; slab {'count', 'last'}: the slab leak lines of ocfs2_dlm over
    the whole ring buffer, read only where the kernel is tainted B (TAINT_BAD_PAGE), else
    None."""
    lines, bad = _body(sec, parse_kmsg.defaults)
    if bad:
        return bad
    drift = None
    if lines:
        m = _KCLOCK.match(lines[0])
        if m:
            drift = round((float(m.group(1)) - float(m.group(2))) / 1000.0, 3)
            lines = lines[1:]
    tainted = boot = slab = None
    m = _KTAINT.match(lines[0]) if lines else None
    if m:
        tainted = None if m.group(1) == '-' else int(m.group(1))
        boot = None if m.group(2) == '-' else m.group(2)
        lines = lines[1:]
        m = _KSLAB.match(lines[0]) if lines else None
        if m:
            if not (tainted or 0) & TAINT_BAD_PAGE:
                raise _Odd('the slab leak count of a kernel not tainted B')
            slab = {'count': int(m.group(1)), 'last': (m.group(2) or '').strip()}
            if slab['count'] and not re.search(DLM_SLAB_LEAK, slab['last']):
                raise _Odd('the last slab leak line is none')
            lines = lines[1:]
    if not lines or not re.match(r'^~~klog 0\Z', lines[-1]):
        raise _Odd('the kernel log could not be read')
    kept = [ln for ln in lines[:-1] if ln.strip()]
    full = len(kept) >= KMSG_KEEP
    # the oldest lines of a full window may be the status lines of a refused orphan whose own
    # line dropped out: alone they would count as OCFS2 errors
    if full:
        kept = _orphan_tail_off(kept)
    if drift is not None and abs(drift) >= _KCLOCK_MIN_S:
        kept = [_shifted(ln, drift) for ln in kept]
        if slab and slab['last']:
            slab['last'] = _shifted(slab['last'], drift)
    counts, last = kmsg_counts(kept)
    return _blank('ok', lines=kept, counts=counts, last=last, clock_drift_s=drift, full=full, tainted=tainted,
                  boot_id=boot, slab=slab)


def _task(line):
    m = _KTASK.search(line)
    return m.groups() if m else None


def _untasked_error(task, line):
    # ocfs2_error() names the device, not the task: the status lines after it may be its own
    return task is None and 'OCFS2: ERROR' in line


def _orphan_tail_off(lines):
    """`lines` without the status lines at their start that the task of the first one logged
    for a refused orphan whose own line is no longer among them: the lines of that task of
    the functions _ORPHAN_TAIL names, up to its first other line."""
    task = _task(lines[0]) if lines and _ORPHAN_TAIL.search(lines[0]) else None
    if task is None:
        return lines
    drop = set()
    for i, ln in enumerate(lines):
        t = _task(ln)
        if _untasked_error(t, ln):
            break
        if t != task:
            continue
        if not _ORPHAN_TAIL.search(ln):
            break
        drop.add(i)
    return [ln for i, ln in enumerate(lines) if i not in drop]


def kmsg_counts(lines):
    """counts {kind: int} and last {kind: line} of kernel lines: each line counts for the first
    kind of KMSG_KINDS that matches it. The -117 status lines the task of an orphan_inode line
    logs next (the reader's one, the three of a delete) are part of that line and count for
    nothing. Any other line of that task ends them, and so does an OCFS2 error that names no
    task: the status lines after that one may be its own."""
    counts = {k: 0 for k, _p in KMSG_KINDS}
    last = {}
    orphan = set()
    for ln in lines:
        task = _task(ln)
        if task in orphan:
            if _ORPHAN_STATUS.search(ln):
                continue
            orphan.discard(task)
        elif _untasked_error(task, ln):
            orphan.clear()
        kind = kmsg_kind(ln)
        if kind is None:
            continue
        counts[kind] += 1
        last[kind] = ln[:400]
        if kind == 'orphan_inode' and task:
            orphan.add(task)
    return counts, last


def kmsg_kind(line):
    """The kind of KMSG_KINDS a kernel line counts for in kmsg_counts, None for none."""
    return next((kind for kind, pat in KMSG_KINDS if pat.search(line)), None)


def journal_abort_of(line):
    """('dev', 'dm-9') or ('uuid', 'B8ACD9') of a journal_aborted line: the device JBD2 names,
    or the start of the UUID the commit thread of the volume carries; None for another line."""
    m = JOURNAL_ABORT.search(line or '')
    if not m:
        return None
    if m.group('uuid'):
        return 'uuid', m.group('uuid')
    return 'dev', m.group('dev') or m.group('sdev')


def dio_errors(lines):
    """{error: {'count', 'last', 'at'}} of the lines kmsg_counts counts as direct_io_failed,
    by the negative error number ocfs2_dio_end_io prints as "bytes = <n>" (None for a line
    without one); at is the position of the last such line."""
    out = {}
    for i, ln in enumerate(lines):
        if kmsg_kind(ln) != 'direct_io_failed':
            continue
        m = _DIO_BYTES.search(ln)
        e = out.setdefault(int(m.group(1)) if m else None, {'count': 0, 'last': '', 'at': -1})
        e['count'] += 1
        e['last'] = ln[:400]
        e['at'] = i
    return out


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
            words = line.lstrip('!').split()
            if not words:
                # MK Dec 2026 - a "!" alone names nothing: the file is not what it claims to be
                raise _Odd('an IPSet line without its entry')
            out['ipsets'][name.lower()].append(words[0][:64])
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
    try:
        parsed = parse_fw_text(text)
    except _Odd as e:
        # the firewall part alone is unknown, never the rest of the probe
        return _blank('unknown', f'the {name} could not be read ({e})', **defaults)
    return _blank('ok', present=True, text=text, parsed=parsed)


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


# a storage id of 64 characters with .state, and room
KV_NAME_MAX = 80


def _kv_files(lines, heads):
    """{(head, name): {KEY: value}} of the blocks _kv in the script prints, each opened by a
    line '<head> <name>' with a head of `heads`. A value over PP_VALUE_MAX characters is None,
    never the start of it. A file the script had to cut makes the whole section unknown:
    what is missing could be any key."""
    out, cur = {}, None
    for line in lines:
        head, sp, rest = line.partition(' ')
        if head in heads and sp:
            # MK Dec 2026 - the whole name: a storage id of 60 characters makes a .conf name of
            # 65, which a cut key never matched. A name longer than any of ours is nothing of
            # PegaProx's: its keys are read and dropped
            cur = out.setdefault((head, rest), {}) if len(rest) <= KV_NAME_MAX else {}
        elif head == 'kv' and sp and cur is not None:
            k, _sep, v = rest.partition('=')
            if _KEY.match(k):
                v = v.strip()
                cur[k] = v if len(v) <= PP_VALUE_MAX else None
        elif line == 'cut':
            raise _Odd('a file is larger than the probe reads')
        else:
            raise _Odd(line[:20])
    return out


_FSCKLOG = re.compile(r'^fscklog (\S{1,64}) ([01]) (repair|check|-) ([0-9]{1,3}|stopped|-) ([0-9]{1,12}|-)\Z')


@_defaults(files={}, results={}, own_errors={}, fsck_logs={})
def parse_pp_conf(sec):
    """files {name: {KEY: value}} of /etc/pegaprox/ocfs2/*.conf ({} when the directory is not
    there), results {storeid: {KEY: value}} of what the fsck unit left of its last run
    (/var/lib/pegaprox-ocfs2/ocfs2-fsck-<storeid>.result, or where a node bundle before 13 left
    it in /var/lib/pegaprox; neither from a directory another user than root can change),
    own_errors {storeid: int|None} the lines
    of FSCK_OWN_ERROR in the log of that run, for each result whose log is there (None: it
    could not be read), and fsck_logs {storeid: {'log' | 'log.1': {'mode' 'repair' | 'check'
    | None, 'rc' int|None (None also for a run its unit was stopped under), 'stopped' bool,
    'at' int|None}}} of the logs of the last two runs on the node, 'at' when each was written
    last, which is the end of its run. A value longer than PP_VALUE_MAX is None (unknown),
    never cut short; a file over PP_FILE_MAX bytes or PP_KEYS_MAX keys makes the section
    unknown."""
    lines, bad = _body(sec, parse_pp_conf.defaults)
    if bad:
        return bad
    if not lines or lines[0] not in ('dir 0', 'dir 1'):
        raise _Odd('first line')
    own, logs, rest = {}, {}, []
    for line in lines[1:]:
        parts = line.split(' ')
        if parts[0] == 'fscklog':
            m = _FSCKLOG.match(line)
            which = 'log.1' if m and m.group(2) == '1' else 'log'
            if not m or not _STOREID.match(m.group(1)) or which in logs.get(m.group(1), {}):
                raise _Odd('fscklog')
            logs.setdefault(m.group(1), {})[which] = {
                'mode': None if m.group(3) == '-' else m.group(3),
                'rc': int(m.group(4)) if m.group(4).isdigit() else None, 'stopped': m.group(4) == 'stopped',
                'at': int(m.group(5)) if m.group(5).isdigit() else None}
        elif parts[0] != 'ownerr':
            rest.append(line)
        elif len(parts) != 3 or not _STOREID.match(parts[1]) or parts[1] in own:
            raise _Odd('ownerr')
        else:
            own[parts[1]] = int(parts[2]) if parts[2].isdigit() and len(parts[2]) <= 9 else None
    got = _kv_files(rest, ('file', 'result') if lines[0] == 'dir 1' else ('result',))
    files, results = {}, {}
    for (head, name), kv in got.items():
        if head == 'file':
            files[name] = kv
        elif not _STOREID.match(name):
            raise _Odd('result file')
        else:
            results[name] = kv
    return _blank('ok', files=files, results=results, own_errors={s: n for s, n in own.items() if s in results},
                  fsck_logs=logs)


@_defaults(present=None, states={})
def parse_trim_state(sec):
    """present (bool: /var/lib/pegaprox-ocfs2/ocfs2-trim is there, or the one in /var/lib/pegaprox a node
    bundle before 13 kept, and root alone can change it), states {storeid: {KEY: value}}
    of the <storeid>.state files the node's trim run leaves (FORMAT, STOREID, AT, RESULT,
    LAST_AT, LAST_BY, LAST_BYTES, ERROR; since bundle 8 also PARTS, FIRST, DONE), read the way
    parse_pp_conf reads its files."""
    lines, bad = _body(sec, parse_trim_state.defaults)
    if bad:
        return bad
    if not lines or lines[0] not in ('dir 0', 'dir 1'):
        raise _Odd('first line')
    states = {}
    for (_head, name), kv in _kv_files(lines[1:], ('file',) if lines[0] == 'dir 1' else ()).items():
        sid = name[:-len('.state')] if name.endswith('.state') else ''
        if not _STOREID.match(sid):
            raise _Odd('state file')
        states[sid] = kv
    return _blank('ok', present=lines[0] == 'dir 1', states=states)


_HBW_REGION = re.compile(r'^region ([0-9A-Fa-f]{32}) num ([0-9]{1,2}) cur ([0-9]{1,12}) p1h ([0-9]{1,12}) '
                         r'p24h ([0-9]{1,12}) t25 ([0-9]{1,12}) t50 ([0-9]{1,12}) n25 ([0-9]{1,9}) '
                         r'n50 ([0-9]{1,9})\Z')
_HBW_KEYS = ('started', 'now', 'step', 'dead_ms', 'o2hb', 'failed')


@_defaults(present=None, clock=None, started=None, now=None, step=None, dead_ms=None, o2hb=None, regions={},
           failed_last=None, failed_max=None)
def parse_hbwatch(sec):
    """What the heartbeat watch of the node keeps in /run/pegaprox-ocfs2/hbwatch: present
    (bool), clock (the node's epoch at this look, to tell a watch that stopped writing),
    started, now (epoch of its last write), step (seconds between samples), dead_ms (the dead
    time it works with, None when it could not read one), o2hb (bool: the heartbeat was
    there), regions {UUID: {'num', 'cur', 'p1h', 'p24h' (ms: last sample, peak of the last
    hour and day), 't25', 't50' (epoch of the last sample at 25 and 50 % of the dead time,
    0 never), 'n25', 'n50' (how often since it started)}}, failed_last (epoch, 0 never) and
    failed_max. The watch replaces the file whole: one of another version, without its end
    line or with a line it does not write is unknown."""
    lines, bad = _body(sec, parse_hbwatch.defaults)
    if bad:
        return bad
    if len(lines) < 2 or not lines[0].startswith('clock ') or lines[1] not in ('file 0', 'file 1'):
        raise _Odd('first lines')
    clock = _opt_int(lines[0][6:])
    out = _blank('ok', **_fresh(parse_hbwatch.defaults))
    out.update(present=lines[1] == 'file 1', clock=clock)
    if not out['present']:
        if len(lines) > 2:
            raise _Odd('lines without a file')
        return out
    body = []
    for ln in lines[2:]:
        if not ln.startswith('w '):
            raise _Odd(ln[:20])
        body.append(ln[2:])
    if not body or body[0] != 'hbwatch 1':
        raise _Odd('a heartbeat watch file of another version')
    if body[-1] != 'end' or body.count('end') != 1:
        raise _Odd('the heartbeat watch file did not end')
    got, regions = {}, {}
    for ln in body[1:-1]:
        parts = ln.split(' ')
        key = parts[0]
        if key in got:
            raise _Odd('twice')
        if key in ('started', 'now', 'step') and len(parts) == 2:
            got[key] = _int(parts[1])
        elif key == 'dead_ms' and len(parts) == 2:
            got[key] = _opt_int(parts[1], 0, 10 ** 6)
        elif key == 'o2hb' and len(parts) == 2 and parts[1] in ('0', '1'):
            got[key] = parts[1] == '1'
        elif key == 'failed' and len(parts) == 3:
            got[key] = (_int(parts[1]), _int(parts[2]))
        elif key == 'region':
            m = _HBW_REGION.match(ln)
            if not m or m.group(1).upper() in regions:
                raise _Odd('region')
            regions[m.group(1).upper()] = dict(zip(('num', 'cur', 'p1h', 'p24h', 't25', 't50', 'n25', 'n50'),
                                                   (int(x) for x in m.groups()[1:])))
        else:
            raise _Odd(key[:20])
    if set(got) != set(_HBW_KEYS):
        raise _Odd('a line is missing')
    out.update(started=got['started'], now=got['now'], step=got['step'], dead_ms=got['dead_ms'],
               o2hb=got['o2hb'], regions=regions, failed_last=got['failed'][0], failed_max=got['failed'][1])
    return out


DMSTAT_FIELDS = ('reads', 'read_merges', 'read_sectors', 'read_ms', 'writes', 'write_merges', 'write_sectors',
                 'write_ms', 'in_flight', 'io_ms', 'queue_ms', 'discards', 'discard_merges', 'discard_sectors',
                 'discard_ms', 'flushes', 'flush_ms')


@_defaults(uptime_ms=None, boot_id=None, maps={})
def parse_dmstat(sec):
    """uptime_ms and boot_id (a reboot changes it and every counter starts again), maps
    {wwid: {'dm', and per DMSTAT_FIELDS the counter of /sys/block/dm-N/stat}}: 11, 15 or 17 of
    them as the kernel has them, the rest None, all None when the file could not be read.
    A map's latency is the change of write_ms (read_ms) over the change of writes (reads)
    between two looks of the same boot."""
    lines, bad = _body(sec, parse_dmstat.defaults)
    if bad:
        return bad
    if not lines or lines[-1] != 'done' or lines.count('done') != 1:
        raise _Odd('the list did not end')
    up = boot = None
    maps, seen = {}, set()
    for line in lines[:-1]:
        parts = line.split()
        if not parts:
            raise _Odd('empty line')
        if parts[0] in seen and parts[0] in ('up', 'boot'):
            raise _Odd('twice')
        if parts[0] == 'up' and len(parts) == 2:
            seen.add('up')
            if parts[1] != '-':
                if not re.match(r'^[0-9]{1,10}(\.[0-9]{1,3})?\Z', parts[1]):
                    raise _Odd('uptime')
                up = int(float(parts[1]) * 1000 + 0.5)
        elif parts[0] == 'boot' and len(parts) == 2:
            seen.add('boot')
            if parts[1] != '-':
                if not re.match(r'^[0-9a-f-]{36}\Z', parts[1]):
                    raise _Odd('boot id')
                boot = parts[1]
        elif parts[0] == 'stat' and len(parts) >= 4:
            dm, wwid, vals = parts[1], parts[2], parts[3:]
            if not _DM.match(dm) or not _WWID.match(wwid) or wwid in maps:
                raise _Odd('map')
            row = dict.fromkeys(DMSTAT_FIELDS)
            if vals != ['-']:
                if len(vals) not in (11, 15, 17):
                    raise _Odd('counters')
                row.update(zip(DMSTAT_FIELDS, (_big(v) for v in vals)))
            row['dm'] = dm
            maps[wwid] = row
        else:
            raise _Odd(parts[0][:20])
    if seen != {'up', 'boot'}:
        raise _Odd('a line is missing')
    return _blank('ok', uptime_ms=up, boot_id=boot, maps=maps)


_PIN = re.compile(r'^[\x21-\x7e]{1,128}\Z')


@_defaults(running=None, nextpin=None, pin=None, grubdefault=None, grubenv=None, kernels={}, more=False, odd=0)
def parse_boot(sec):
    """What decides the next boot of a node, raw; ocfs2_kernels.next_boot() reads it.
    running (uname -r), nextpin and pin (what /etc/kernel/next-boot-pin and
    /etc/kernel/proxmox-boot-pin name, None without a pin), grubdefault (the last GRUB_DEFAULT
    of /etc/default/grub and grub.d, quotes off, '?' for anything not printable), grubenv
    {'saved_entry', 'next_entry'} (None each when unset), kernels {release: {'initrd' bool,
    'missing' [module] of BOOT_MODULES, None when modinfo could not tell}} of every
    /boot/vmlinuz-*, more (over BOOT_KERNELS_MAX, the list is cut), odd (vmlinuz files whose
    name is no kernel release). Without its end line the section is unknown."""
    lines, bad = _body(sec, parse_boot.defaults)
    if bad:
        return bad
    if not lines or lines[-1] != 'done' or lines.count('done') != 1:
        raise _Odd('the boot list did not end')
    got, kernels, more, odd = {}, {}, False, 0
    for line in lines[:-1]:
        parts = line.split(' ')
        key = parts[0]
        if key in ('running', 'nextpin', 'pin', 'grubdefault', 'grubenv') and key in got:
            raise _Odd('twice')
        if key == 'running' and len(parts) == 2:
            if not _KVER.match(parts[1]):
                raise _Odd('running kernel')
            got[key] = parts[1]
        elif key in ('nextpin', 'pin') and len(parts) == 2:
            if not _PIN.match(parts[1]):
                raise _Odd(key)
            got[key] = None if parts[1] == '-' else parts[1]
        elif key == 'grubdefault' and len(parts) == 2:
            if len(parts[1]) > 512 or not re.match(r'^[\x21-\x7e]+\Z', parts[1]):
                raise _Odd(key)
            got[key] = None if parts[1] == '-' else parts[1]
        elif key == 'grubenv' and len(parts) == 3:
            if not all(_PIN.match(p) or (len(p) <= 512 and re.match(r'^[\x21-\x7e]+\Z', p)) for p in parts[1:]):
                raise _Odd(key)
            got[key] = {'saved_entry': None if parts[1] == '-' else parts[1],
                        'next_entry': None if parts[2] == '-' else parts[2]}
        elif key == 'kernel' and len(parts) == 4 and parts[2] in ('0', '1'):
            if not _KVER.match(parts[1]) or parts[1] in kernels:
                raise _Odd('kernel release')
            if parts[3] == '?':
                missing = None
            elif parts[3] == '-':
                missing = []
            else:
                missing = parts[3].split(',')
                if not all(m in BOOT_MODULES for m in missing) or len(set(missing)) != len(missing):
                    raise _Odd('module')
            kernels[parts[1]] = {'initrd': parts[2] == '1', 'missing': missing}
        elif line == 'more':
            more = True
        elif line == 'oddkernel':
            odd += 1
        else:
            raise _Odd(key[:20])
    if set(got) != {'running', 'nextpin', 'pin', 'grubdefault', 'grubenv'}:
        raise _Odd('a line is missing')
    return _blank('ok', kernels=kernels, more=more, odd=odd, **got)


def parse_mpath_table(text):
    """{'features' [str], 'hwhandler' str|None, 'hw_args' [str], 'init_pg' int, 'groups'
    [{'selector', 'selector_args' [str], 'paths' [maj:min]}]} of one dm-multipath table as
    `dmsetup table` prints it: <start> <len> multipath <#features> <features...> <#hw>
    <handler...> <#groups> <first group> then per group <selector> <#args> <args...> <#paths>
    <#path args> and per path <maj:min> <args...>. Counts that do not add up to the words of
    the line raise _Odd: a table read halfway would show groups that are not there."""
    w = text.split()

    def num(i):
        if i >= len(w) or not _INT.match(w[i]):
            raise _Odd('a count of the multipath table')
        return int(w[i])

    if len(w) < 3 or w[2] != 'multipath':
        raise _Odd('not a multipath table')
    num(0)
    num(1)

    def take(i):
        n = num(i)
        part = w[i + 1:i + 1 + n]
        if len(part) != n:
            raise _Odd('the multipath table ends early')
        return part, i + 1 + n

    feats, i = take(3)
    hw, i = take(i)
    npg, init = num(i), num(i + 1)
    i += 2
    groups = []
    for _g in range(npg):
        if i >= len(w):
            raise _Odd('the multipath table ends early')
        sel = w[i]
        args, i = take(i + 1)
        npath, nargs = num(i), num(i + 1)
        i += 2
        paths = []
        for _p in range(npath):
            if i >= len(w) or not _MAJMIN.match(w[i]):
                raise _Odd('a path of the multipath table')
            paths.append(w[i])
            i += 1 + nargs
        groups.append({'selector': sel, 'selector_args': args, 'paths': paths})
    if i != len(w):
        raise _Odd('the multipath table has more than it counts')
    return {'features': feats, 'hwhandler': hw[0] if hw else None, 'hw_args': hw[1:], 'init_pg': init,
            'groups': groups}


_MP_NAME = re.compile(r'^[A-Za-z0-9_.:-]{1,128}\Z')
_MP_WORD = re.compile(r'^[A-Za-z0-9_.-]{1,32}\Z')


def _unquote(v):
    v = v.strip()
    return v[1:-1] if len(v) >= 2 and v[0] == v[-1] == '"' else v


@_defaults(running=None, maps={}, paths={}, devices=[], multipaths=[])
def parse_mp_policy(sec):
    """What dm-multipath runs, per map and path. running (bool: multipathd runs), maps
    {wwid: {'name', 'features' [str], 'hwhandler' str|None, 'groups' [{'selector',
    'selector_args', 'paths' [maj:min]}] in the kernel's order, 'failback' str|None,
    'switch_grp' int|None (multipathd's count of path group switches)}} - features and groups
    None for a map the kernel table did not list -, paths {maj:min: {'wwid', 'dev', 'prio'
    int|None, 'checker', 'dm_state'}}, devices and multipaths [{key: value}]: the entries of
    multipathd's configuration that apply here, in its order (a later one wins key by key).
    One of the four reads failing, or a table whose counts do not add up, is unknown."""
    lines, bad = _body(sec, parse_mp_policy.defaults)
    if bad:
        return bad
    running, tables, rows, paths, cfg, rcs = None, {}, {}, {}, {}, {}
    for line in lines:
        if line in ('running 0', 'running 1') and running is None:
            running = line.endswith('1')
            continue
        m = re.match(r'^(t_rc|m_rc|p_rc|c_rc) ([0-9]{1,3})\Z', line)
        if m and m.group(1) not in rcs:
            rcs[m.group(1)] = int(m.group(2))
            continue
        tag, _sp, rest = line.partition(' ')
        if tag == 't':
            if rest.strip() == 'No devices found':
                continue
            name, sep, table = rest.partition(': ')
            if not sep or not _MP_NAME.match(name) or name in tables:
                raise _Odd('table')
            tables[name] = parse_mpath_table(table)
        elif tag == 'm':
            if rest == 'ok':
                continue
            f = rest.split('|')
            if len(f) != 5 or not _MP_NAME.match(f[0]) or not _WWID.match(f[1]) or f[1] in rows:
                raise _Odd('map')
            hw = f[4].split()
            rows[f[1]] = {'name': f[0], 'failback': f[2] if _MP_WORD.match(f[2]) else None,
                          'switch_grp': int(f[3]) if _INT.match(f[3]) else None,
                          'hwhandler': hw[1][:32] if len(hw) > 1 else None}
        elif tag == 'p':
            if rest == 'ok':
                continue
            f = rest.split('|')
            if len(f) != 6 or not _MAJMIN.match(f[2]) or not _BLK.match(f[1]) or f[2] in paths:
                raise _Odd('path')
            paths[f[2]] = {'wwid': f[0] if _WWID.match(f[0]) else None, 'dev': f[1],
                           'prio': int(f[3]) if _SINT.match(f[3]) else None,
                           'checker': f[4] if _MP_WORD.match(f[4]) else None,
                           'dm_state': f[5] if _MP_WORD.match(f[5]) else None}
        elif tag == 'c':
            parts = line.split(' ', 4)
            if len(parts) < 4 or parts[1] not in ('d', 'w') or not _INT.match(parts[2]) \
                    or not re.match(r'^[a-z_]{1,40}\Z', parts[3]):
                raise _Odd('configuration')
            entry = cfg.setdefault((parts[1], int(parts[2])), {})
            entry[parts[3]] = _unquote(parts[4] if len(parts) == 5 else '')[:256]
        else:
            raise _Odd(tag[:20])
    if running is None:
        raise _Odd('a line is missing')
    if running and any(rcs.get(k) != 0 for k in ('t_rc', 'm_rc', 'p_rc', 'c_rc')):
        raise _Odd('dmsetup or multipathd did not answer')
    maps = {}
    for wwid, r in rows.items():
        t = tables.get(r['name'])
        maps[wwid] = {'name': r['name'], 'features': t['features'] if t else None,
                      'hwhandler': t['hwhandler'] if t else r['hwhandler'], 'groups': t['groups'] if t else None,
                      'failback': r['failback'], 'switch_grp': r['switch_grp']}
    return _blank('ok', running=running, maps=maps, paths=paths,
                  devices=[v for (s, _n), v in cfg.items() if s == 'd'],
                  multipaths=[v for (s, _n), v in cfg.items() if s == 'w'])


_NETDEV = re.compile(r'^[A-Za-z0-9._@:-]{1,15}\Z')


@_defaults(conns={}, o2net={}, dst={}, ping={}, ping_tool=None, more=False)
def parse_mtu(sec):
    """conns {sessionN: portal} of the iSCSI connections, o2net {IPv4: local bool|None} of the
    o2cb nodes in configfs, dst {IPv4: {'dev', 'mtu', 'route', 'lower', 'src', 'eff'} or None
    when no route came back}: mtu of the interface, route the MTU of the route itself (a
    locked one too), lower the smallest below the interface, eff the smallest of the three
    (int|None each). ping {IPv4: {'small', 'large'}}: exit codes of a 56-byte ping and of one
    of eff bytes that must not fragment (0 reached; large None when not sent). ping_tool is
    False when the node has no ping; more: over MTU_DESTS_MAX destinations, the rest untested."""
    lines, bad = _body(sec, parse_mtu.defaults)
    if bad:
        return bad
    conns, o2net, dst, ping, tool, more = {}, {}, {}, {}, True, False

    def opt(v):
        return None if v == '-' else _int(v, 0, 1 << 20)
    for line in lines:
        parts = line.split(' ')
        if parts[0] == 'conn' and len(parts) == 3 and _SID.match(parts[1]):
            conns[parts[1]] = _ipv4(parts[2])
        elif parts[0] == 'o2net' and len(parts) == 3:
            o2net[_ipv4(parts[1])] = {'1': True, '0': False}.get(parts[2])
        elif parts[0] == 'dst' and len(parts) == 3 and parts[2] == 'none':
            dst[_ipv4(parts[1])] = None
        elif parts[0] == 'dst' and len(parts) == 12 and parts[2::2] == ['dev', 'mtu', 'route', 'lower', 'src']:
            ip = _ipv4(parts[1])
            if not _NETDEV.match(parts[3]) or ip in dst:
                raise _Odd('route')
            vals = [opt(parts[5]), opt(parts[7]), opt(parts[9])]
            known = [v for v in vals if v]
            dst[ip] = {'dev': parts[3], 'mtu': vals[0], 'route': vals[1], 'lower': vals[2],
                       'src': None if parts[11] == '-' else _ipv4(parts[11]), 'eff': min(known) if known else None}
        elif parts[0] == 'ping' and len(parts) == 4:
            ping[_ipv4(parts[1])] = {'small': _int(parts[2], 0, 255),
                                     'large': None if parts[3] == '-' else _int(parts[3], 0, 255)}
        elif line == 'ping -':
            tool = False
        elif line == 'more':
            more = True
        else:
            raise _Odd(parts[0][:20])
    if any(ip not in dst or dst[ip] is None for ip in ping):
        raise _Odd('a ping without its route')
    return _blank('ok', conns=conns, o2net=o2net, dst=dst, ping=ping, ping_tool=tool, more=more)


def lock_type(name):
    """What an OCFS2 lock name locks ('inode', 'read/write', 'open', ...), None for no lock name."""
    return LOCK_TYPES.get(name[0]) if isinstance(name, str) and LOCK_NAME.match(name) else None


def lock_inode(name):
    """The inode (block) number in a lock name of an inode, data, open, read/write, flock or
    refcount lock: type, 6 pad, 16 hex digits of the block, 8 of the generation. None for
    other names: a dentry lock names its parent, a superblock lock no inode."""
    if not (isinstance(name, str) and LOCK_NAME.match(name)) or name[0] not in _LOCK_BLOCK_TYPES \
            or len(name) < 23:
        return None
    return int(name[7:23], 16)


def _level(text):
    v = int(text) if _SINT.match(text) else None
    if v not in DLM_LEVELS:
        raise _Odd('lock level')
    return DLM_LEVELS[v]


def _nums(text):
    return [int(t) for t in text.split() if _INT.match(t) and int(t) <= 254]


# dlm_state is read for what it says; a line whose layout is not this keeps None in its
# fields rather than making every lock of the node unknown
_DLM_FIELDS = (
    ('Domain', re.compile(r'^Domain: (\S+)'), ('domain',)),
    ('Thread Pid', re.compile(r'^Thread Pid: -?[0-9]+\s+Node: ([0-9]{1,3})\s+State: ([A-Z_]+)'), ('node', 'state')),
    ('Domain Map', re.compile(r'^Domain Map:(.*)\Z'), ('domain_map',)),
    ('Live Map', re.compile(r'^Live Map:(.*)\Z'), ('live_map',)),
    ('Lock Resources', re.compile(r'^Lock Resources: ([0-9]+) \(([0-9]+)\)'), ('lockres', 'lockres_total')),
    ('Lists', re.compile(r'^Lists:(.*)\Z'), ('lists',)),
    ('Dead Node', re.compile(r'^Dead Node: ([0-9]{1,3})'), ('dead_node',)),
    ('Recovery Pid', re.compile(r'^Recovery Pid: -?[0-9]+\s+Master: ([0-9]{1,3})\s+State: ([A-Z_]+)'),
     ('reco_master', 'reco_state')),
    ('Recovery Map', re.compile(r'^Recovery Map:(.*)\Z'), ('reco_map',)),
)
_DLM_KEYS = ('domain', 'node', 'state', 'domain_map', 'live_map', 'lockres', 'lockres_total', 'lists',
             'dead_node', 'reco_master', 'reco_state', 'reco_map')


def _dlm_line(d, text):
    for head, rx, keys in _DLM_FIELDS:
        if not text.startswith(head + ':'):
            continue
        m = rx.match(text)
        if not m:
            return
        for k, v in zip(keys, m.groups()):
            if k in ('domain_map', 'live_map', 'reco_map'):
                d[k] = _nums(v)
            elif k == 'lists':
                d[k] = dict(re.findall(r'([A-Za-z]+)=([A-Za-z]+)', v))
            elif k in ('domain', 'state', 'reco_state'):
                d[k] = v[:64]
            else:
                d[k] = int(v)
        return
    raise _Odd('dlm_state line')


def _vol():
    return {'read': True, 'cut': False, 'lockres': None, 'waiting': None, 'busy': None, 'odd': None,
            'totals': None, 'waiters': [], 'slow': [], 'bytes': None}


@_defaults(debugfs=None, available=None, fs_stats=None, now_us=None, volumes={}, dlm={}, dlmfs={}, ocfs2_tool=None)
def parse_locks(sec):
    """Lock waits per OCFS2 volume of the node (UUID as debugfs names it). debugfs (bool),
    available (bool: OCFS2 has its debugfs directory), fs_stats (True/False from the kernel
    config: without CONFIG_OCFS2_FS_STATS every wait reads 0; None when /boot holds no
    config), now_us (the node's clock), volumes {UUID: {'read' (False: the look's byte budget
    was used up before this volume), 'cut' (only part of it was read), 'lockres', 'waiting',
    'busy', 'odd' (lines of another layout), 'totals' {'gets_pr', 'gets_ex', 'fail_pr',
    'fail_ex', 'ns_pr', 'ns_ex'}, 'waiters' [{'name', 'type', 'inode', 'age_us' (None
    without a clock), 'level', 'requested', 'blocking', 'ro', 'ex'}] oldest first, 'slow'
    [{'name', 'type', 'inode', 'max_pr_us', 'max_ex_us'}], 'bytes'}}, dlm {UUID: {'domain',
    'node', 'state', 'domain_map', 'live_map', 'lockres', 'lockres_total', 'lists', 'dead_node',
    'reco_master', 'reco_state' ('ACTIVE' while it recovers a node), 'reco_map'}}, dlmfs
    {UUID: lock files} of the lock domains OCFS2 tools keep in dlmfs, ocfs2_tool (whether
    tunefs.ocfs2, fsck.ocfs2 or mkfs.ocfs2 ran around that read; None from an older probe).
    A volume without its end line, a lock name that is none, or a line the script does not
    print makes the section unknown."""
    lines, bad = _body(sec, parse_locks.defaults)
    if bad:
        return bad
    head, vols, dlm, dlmfs, tool = {}, {}, {}, {}, None
    cur = dcur = None
    for line in lines:
        parts = line.split(' ')
        key = parts[0]
        if cur is not None and key not in ('count', 'tot', 'wait', 'slow', 'end', 'over'):
            raise _Odd('a volume without its end')
        if key in ('debugfs', 'ocfs2') and len(parts) == 2 and parts[1] in ('0', '1') and key not in head:
            head[key] = parts[1] == '1'
        elif key == 'fs_stats' and len(parts) == 2 and parts[1] in ('0', '1', '-') and key not in head:
            head[key] = None if parts[1] == '-' else parts[1] == '1'
        elif key == 'now' and len(parts) == 2 and key not in head:
            head[key] = None if parts[1] == '-' else _big(parts[1])
        elif key == 'fs' and len(parts) == 2:
            if not _UUID32.match(parts[1]) or parts[1].upper() in vols:
                raise _Odd('volume')
            cur = vols[parts[1].upper()] = _vol()
            dcur = None
        elif key == 'over' and len(parts) == 1 and cur is not None and cur['lockres'] is None:
            cur['read'], cur['cut'] = False, True
            cur = None
        elif key == 'count' and len(parts) == 6 and cur is not None and cur['lockres'] is None:
            cur['lockres'], cur['waiting'], cur['busy'], cur['odd'] = (_int(p) for p in parts[1:5])
            if parts[5] not in ('0', '1'):
                raise _Odd('cut')
            cur['cut'] = parts[5] == '1'
        elif key == 'tot' and len(parts) == 7 and cur is not None and cur['lockres'] is not None:
            cur['totals'] = dict(zip(('gets_pr', 'gets_ex', 'fail_pr', 'fail_ex', 'ns_pr', 'ns_ex'),
                                     (_big(p) for p in parts[1:])))
        elif key == 'wait' and len(parts) == 8 and cur is not None and cur['totals'] is not None:
            if not LOCK_NAME.match(parts[1]):
                raise _Odd('lock name')
            age = -1 if parts[2] == '-1' else _big(parts[2])
            cur['waiters'].append({'name': parts[1], 'type': lock_type(parts[1]), 'inode': lock_inode(parts[1]),
                                   'age_us': None if age < 0 else age, 'level': _level(parts[3]),
                                   'requested': _level(parts[4]), 'blocking': _level(parts[5]),
                                   'ro': _int(parts[6]), 'ex': _int(parts[7])})
        elif key == 'slow' and len(parts) == 4 and cur is not None and cur['totals'] is not None:
            if not LOCK_NAME.match(parts[1]):
                raise _Odd('lock name')
            cur['slow'].append({'name': parts[1], 'type': lock_type(parts[1]), 'inode': lock_inode(parts[1]),
                                'max_pr_us': _big(parts[2]), 'max_ex_us': _big(parts[3])})
        elif key == 'end' and len(parts) == 2 and cur is not None and cur['totals'] is not None:
            cur['bytes'] = _int(parts[1])
            cur = None
        elif key == 'dlmfs' and len(parts) == 3:
            if not _UUID32.match(parts[1]) or parts[1].upper() in dlmfs or not parts[2].isdigit():
                raise _Odd('dlmfs domain')
            dlmfs[parts[1].upper()] = int(parts[2])
        elif key == 'ocfs2tool' and len(parts) == 2 and parts[1] in ('0', '1') and tool is None:
            tool = parts[1] == '1'
        elif key == 'dlm' and len(parts) == 2:
            if not _UUID32.match(parts[1]) or parts[1].upper() in dlm:
                raise _Odd('dlm domain')
            dcur = dlm[parts[1].upper()] = dict.fromkeys(_DLM_KEYS)
        elif line.startswith('= ') and dcur is not None:
            _dlm_line(dcur, line[2:])
        else:
            raise _Odd(key[:20])
    if cur is not None:
        raise _Odd('a volume without its end')
    if set(head) != {'debugfs', 'fs_stats', 'now', 'ocfs2'}:
        raise _Odd('a line is missing')
    return _blank('ok', debugfs=head['debugfs'], available=head['ocfs2'], fs_stats=head['fs_stats'],
                  now_us=head['now'], volumes=vols, dlm=dlm, dlmfs=dlmfs, ocfs2_tool=tool)


def kmsg_device(line):
    """The device a kernel line is about (sdX of a SCSI line, sdX or dm-N of the block
    layer), None when it names none. A sense code counts for a domain only on a path of a
    domain map."""
    m = _KMSG_DEV.search(line or '')
    return next((g for g in m.groups() if g), None) if m else None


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


@_defaults(regions={})
def parse_hb_labels(sec):
    """regions {UUID: {'dev' dm-N|None, 'label' str|None, 'read' bool}} of the heartbeat
    regions in configfs: read where mounted.ocfs2 answered for the region's device and showed
    that region on it, with its label. A region without a device or whose writes lag is not
    read at all, one whose scan hung or failed is not read either."""
    lines, bad = _body(sec, parse_hb_labels.defaults)
    if bad:
        return bad
    out, cur, buf = {}, None, []

    def close():
        if cur is None:
            return
        rows, outcome = _bnd_lines(buf, 'scan')
        got = [r for r in parse_mounted_ocfs2_lines(rows) if r['uuid'] == cur] if outcome == ('rc', 0) else []
        out[cur].update(read=bool(got), label=got[0]['label'] if got else None)

    for line in lines:
        parts = line.split(' ')
        if parts[0] in ('region', 'skip'):
            close()
            cur, buf = None, []
            if len(parts) != (3 if parts[0] == 'region' else 2) or not _UUID32.match(parts[1]) \
                    or parts[1].upper() in out:
                raise _Odd('region')
            if parts[0] == 'region' and not _DM.match(parts[2]):
                raise _Odd('device')
            out[parts[1].upper()] = {'dev': parts[2] if parts[0] == 'region' else None, 'label': None, 'read': False}
            if parts[0] == 'region':
                cur = parts[1].upper()
        elif cur is not None and line.startswith('scan '):
            buf.append(line)
        else:
            raise _Odd(line[:20])
    close()
    return _blank('ok', regions=out)


# what a volume of a directory storage is called below its mount: images/<vmid>/<name>, one
# directory deeper for a storage path below the mount
_IMG_REL = re.compile(r'^(?:[A-Za-z0-9_.+-]{1,64}/)?images/[0-9]{1,9}/[A-Za-z0-9_.+-]{1,200}\Z')


@_defaults(mounts={}, more=False)
def parse_images(sec):
    """mounts {mountpoint: {'files' {path below the mount: length in bytes} | None, 'why'
    str|None, 'odd' int}} of the OCFS2 mounts the section walked; files is None where the
    listing hung, failed, was cut or came too late. A name that is no volume name is left
    out and counted (odd): files of a user should not make the section unknown. more: over
    64 mounts, the list is cut."""
    lines, bad = _body(sec, parse_images.defaults)
    if bad:
        return bad
    out, cur, buf, more, count = {}, None, [], False, None

    def close():
        if cur is None:
            return
        if buf == ['img late']:
            out[cur].update(why='no time was left for the listing')
            return
        rows, outcome = _bnd_lines(buf, 'img')
        if outcome != ('rc', 0):
            out[cur].update(why='the listing hangs' if outcome[0] == 'hanging' else 'the listing did not end')
            return
        files, odd = {}, 0
        for row in rows:
            if not row.strip():
                continue
            size, _sep, rel = row.partition(' ')
            if _INT.match(size) and _IMG_REL.match(rel):
                files[rel] = int(size)
            else:
                odd += 1
        out[cur].update(files=files, odd=odd)

    for line in lines:
        if line.startswith('mount '):
            close()
            target = line[6:]
            if not target.startswith('/') or len(target) > 4096 or target in out:
                raise _Odd('mount line')
            cur, buf = target, []
            out[cur] = {'files': None, 'why': None, 'odd': 0}
        elif line == 'more':
            more = True
        elif line.startswith('walked '):
            close()
            cur = None
            count = _int(line[7:])
        elif cur is not None and line.startswith('img'):
            buf.append(line)
        else:
            raise _Odd(line[:20])
    if count is None or count != len(out) + (1 if more else 0):
        raise _Odd('the mount list did not end')
    return _blank('ok', mounts=out, more=more)


_QEMU_DRIVE = re.compile(r'^drive ([1-9][0-9]{0,8}) ((?:scsi|virtio|sata|ide)[0-9]{1,3}) ([a-z]{1,16}|-) '
                         r'([a-z]{1,16}|-)\Z')


@_defaults(vms={}, more=False)
def parse_qemu(sec):
    """vms {vmid: {drive: {'werror', 'rerror'}}} of the QEMUs running on the node, from their
    command lines: what each drive was started with, None where it names none. A VM without
    a drive on its command line is not listed. more: past QEMU_MAX, the list is cut."""
    lines, bad = _body(sec, parse_qemu.defaults)
    if bad:
        return bad
    vms, more = {}, False
    for line in lines:
        if line == 'more' and not more:
            more = True
            continue
        m = _QEMU_DRIVE.match(line)
        if not m:
            raise _Odd(line[:20])
        drives = vms.setdefault(int(m.group(1)), {})
        if m.group(2) in drives:
            raise _Odd('a drive twice')
        drives[m.group(2)] = {'werror': None if m.group(3) == '-' else m.group(3),
                              'rerror': None if m.group(4) == '-' else m.group(4)}
    return _blank('ok', vms=vms, more=more)


_BOOT_ID = re.compile(r'^[0-9a-f-]{36}\Z')


def _switch_on(lines, key, most):
    if len(lines) > most:
        return True
    got = {}
    for ln in lines:
        if ln == '' or ln.startswith('#'):
            continue
        k, sep, value = ln.partition('=')
        if not sep or k not in ('FORMAT', key) or k in got:
            return True
        got[k] = value
    return not (got.get('FORMAT') == '1' and got.get(key) == '0')


def jfence_switch(lines):
    """Whether the journal fence of a node is on, from the lines of /etc/pegaprox/ocfs2/jfence
    as packaging/ocfs2/ocfs2-jfence reads them: off only for FORMAT=1 and FENCE=0, each once,
    with nothing but empty lines and comments besides, in JFENCE_LINES lines at most."""
    return _switch_on(lines, 'FENCE', JFENCE_LINES)


def vmlock_switch(lines):
    """Whether the VM start guard of a node is on, from the lines of /etc/pegaprox/ocfs2/vmlock
    as packaging/ocfs2/ocfs2-vmlock reads them: off only for FORMAT=1 and GUARD=0, by the
    rules of jfence_switch()."""
    return _switch_on(lines, 'GUARD', VMLOCK_LINES)


@_defaults(boot_id=None, switch_file=None, switch=None, marker=None)
def parse_jfence(sec):
    """What the journal fence of the node reads and leaves: boot_id (the boot the node runs,
    None when it could not be read), switch_file (bool: /etc/pegaprox/ocfs2/jfence is there),
    switch (bool, as the fence reads that file; on without it) and marker ({KEY: value} of
    /var/lib/pegaprox-ocfs2/ocfs2-jfence.marker, which the fence writes before it fences the
    node: FORMAT, AT, BOOT, DEVICE, JOURNAL, MOUNTPOINT, STOREID, WWID, METHOD; None for none,
    and for one in a directory another user than root can change)."""
    lines, bad = _body(sec, parse_jfence.defaults)
    if bad:
        return bad
    if len(lines) < 4 or lines[-1] != 'done' or lines.count('done') != 1 or not lines[0].startswith('boot '):
        raise _Odd('the section did not end')
    boot = lines[0][5:]
    if boot != '-' and not _BOOT_ID.match(boot):
        raise _Odd('boot id')
    if lines[1] not in ('switch 0', 'switch 1'):
        raise _Odd('switch')
    k, text = 2, []
    # an empty line comes as 's ', or as 's' where the way back dropped the blank
    while lines[k] == 's' or lines[k].startswith('s '):
        text.append(lines[k][2:])
        k += 1
    if (lines[1] == 'switch 0' and text) or lines[k] not in ('marker 0', 'marker 1'):
        raise _Odd('marker')
    rest = lines[k + 1:-1]
    if lines[k] == 'marker 0' and rest:
        raise _Odd('a marker without its file')
    marker = _kv_files(['file marker'] + rest, ('file',))[('file', 'marker')] if lines[k] == 'marker 1' else None
    return _blank('ok', boot_id=None if boot == '-' else boot, switch_file=lines[1] == 'switch 1',
                  switch=jfence_switch(text) if lines[1] == 'switch 1' else True, marker=marker)


_VMLOCK_KEYS = ('FORMAT', 'VMID', 'MODE', 'PID', 'STARTED', 'STATE', 'HELD', 'HERE', 'IMAGES', 'BUSY',
                'BUSY_COUNT')
_HOLDER_MODES = ('take', 'follow', 'adopt')


def _epoch(v):
    return int(v) if isinstance(v, str) and re.match(r'^[0-9]{1,12}\Z', v) else None


@_defaults(switch_file=None, switch=None, now=None, snippet=None, holders={}, running={}, more=False)
def parse_vmlock(sec):
    """What the VM start guard of the node reads and keeps: switch_file (bool: the switch file
    /etc/pegaprox/ocfs2/vmlock is there), switch (bool, as the guard reads it; on without it),
    now (the node's clock, None where it could not be read), snippet (ok, missing or differs: the
    snippet of the hookscript in the storage pegaprox-snippets of the node, against the one of its
    node scripts; node bundle 15 kept none there), holders {vmid: {'alive' bool (its
    process runs), 'mode' take|follow|adopt|None, 'state' waiting|holding|None, 'started',
    'held', 'here' (epochs or None), 'images' int|None (held), 'busy' [node paths another
    node holds, the first 8], 'busy_count' int|None}}, running {vmid: the epoch its QEMU
    started, None where it cannot be told} of the QEMUs that run here, and more (a list was
    cut). A holder state that is not FORMAT 1 is left out."""
    lines, bad = _body(sec, parse_vmlock.defaults)
    if bad:
        return bad
    if len(lines) < 3 or lines[-1] != 'done' or lines.count('done') != 1 or lines[0] not in ('switch 0', 'switch 1'):
        raise _Odd('the section did not end')
    k, text = 1, []
    while lines[k] == 's' or lines[k].startswith('s '):
        text.append(lines[k][2:])
        k += 1
    if lines[0] == 'switch 0' and text:
        raise _Odd('switch lines without the file')
    if not lines[k].startswith('now '):
        raise _Odd('now')
    now = None if lines[k] == 'now -' else _int(lines[k][4:], 0, 10 ** 12)
    k += 1
    if lines[k] not in ('snippet ok', 'snippet missing', 'snippet differs'):
        raise _Odd('snippet')
    snippet = lines[k][8:]
    holders, running, more, cur, block = {}, {}, False, None, []

    def close():
        if cur is None:
            return
        kv = _kv_files(['file h'] + block, ('file',))[('file', 'h')]
        if kv.get('FORMAT') != '1' or kv.get('VMID') != str(cur[0]):
            return
        busy = [b for b in (kv.get('BUSY') or '').split(',') if b][:8]
        holders[cur[0]] = {
            'alive': cur[1], 'mode': kv.get('MODE') if kv.get('MODE') in _HOLDER_MODES else None,
            'state': kv.get('STATE') if kv.get('STATE') in ('waiting', 'holding') else None,
            'started': _epoch(kv.get('STARTED')), 'held': _epoch(kv.get('HELD')), 'here': _epoch(kv.get('HERE')),
            'images': _epoch(kv.get('IMAGES')), 'busy': busy, 'busy_count': _epoch(kv.get('BUSY_COUNT'))}

    for line in lines[k + 1:-1]:
        parts = line.split(' ')
        if parts[0] == 'holder' and len(parts) == 3 and parts[2] in ('0', '1'):
            close()
            vmid = _int(parts[1], 1, 999999999)
            if vmid in holders:
                raise _Odd('a holder twice')
            cur, block = (vmid, parts[2] == '1'), []
        elif parts[0] in ('kv', 'cut') and cur is not None and not running:
            block.append(line)
        elif parts[0] == 'run' and len(parts) == 3:
            close()
            cur = None
            vmid = _int(parts[1], 1, 999999999)
            if vmid in running:
                raise _Odd('a QEMU twice')
            running[vmid] = None if parts[2] == '-' else _int(parts[2], 0, 10 ** 12)
        elif line in ('more', 'runmore'):
            close()
            cur = None
            more = True
        else:
            raise _Odd(parts[0][:20])
    close()
    return _blank('ok', switch_file=lines[0] == 'switch 1',
                  switch=vmlock_switch(text) if lines[0] == 'switch 1' else True, now=now, snippet=snippet,
                  holders=holders, running=running, more=more)


PARSERS = {
    'host': parse_host, 'packages': parse_packages, 'modules': parse_modules,
    'cluster_conf': parse_cluster_conf, 'o2cb_conf': parse_o2cb_conf, 'configfs': parse_configfs,
    'o2hb': parse_o2hb, 'units': parse_units, 'mounts': parse_mounts, 'fs_state': parse_fs_state,
    'iscsi': parse_iscsi, 'iscsi_sys': parse_iscsi_sys, 'fc': parse_fc, 'multipath': parse_multipath,
    'mp_extra': parse_mp_extra, 'blockdev': parse_blockdev, 'kmsg': parse_kmsg,
    'fw_status': parse_fw_status, 'cluster_fw': parse_cluster_fw, 'host_fw': parse_host_fw,
    'net': parse_net, 'pp_conf': parse_pp_conf, 'hbwatch': parse_hbwatch, 'trim_state': parse_trim_state,
    'dmstat': parse_dmstat, 'boot': parse_boot, 'mp_policy': parse_mp_policy, 'mtu': parse_mtu,
    'locks': parse_locks, 'signatures': parse_signatures, 'pvs': parse_pvs, 'ocfs2_devs': parse_ocfs2_devs,
    'hb_labels': parse_hb_labels, 'images': parse_images, 'qemu': parse_qemu, 'jfence': parse_jfence,
    'vmlock': parse_vmlock,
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
  if [ -z "$PP_DM" ] || [ -z "$PP_SIZE" ]; then echo skipped; return 0; fi
  _bnd edges 30 _edges "$PP_SIZE"
}
_deep_samples() {
  if [ -z "$PP_DM" ] || [ -z "$PP_SIZE" ]; then echo skipped; return 0; fi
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
if [ ${#PP_WWID} -lt 4 ] || [ ${#PP_WWID} -gt 96 ]; then echo "~~bad-wwid"; exit 3; fi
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
            f'PP_STOP={DEEP_TIMEOUT - BUDGET_MARGIN}', f'PP_MIN={SECTION_MIN}', f"echo '{DEEP_HEADER}'"]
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
