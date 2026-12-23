# -*- coding: utf-8 -*-
"""How long the guests on the OCFS2 datastores wait for a disk before they give up - MK Dec 2026

When a node of the domain crashes, every guest on the other nodes may wait for its disk until
the survivors evict that node: the heartbeat dead time, plus what the paths take to fail over.
By default a Linux guest gives a SCSI command up after 30 s and Windows after 60 s, and one
that does may see I/O errors. Not so a Linux guest on VirtIO SCSI: its driver answers a
timeout by starting the timer again (virtscsi_eh_timed_out), so such a disk waits however
long it takes (lab: 68.5 s of stall with the 30 s default, 35 timeouts counted, no error, no
read-only filesystem), and virtio-blk has no command timeout at all. Those disks are listed
but not judged; SATA, IDE and LSI controllers and Windows are. The guest tools of ESXi raise
these timeouts as a margin (180 s on Linux).

  recommended()  max(180, dead time + path budget + 60). Without a measured budget the dead
                 time stands in for it, since the threshold is set to cover the budget
  check()        reads the timeouts through the QEMU guest agent, on demand: GUESTS_MAX guests
                 per call at most, FANOUT at a time, GUEST_DEADLINE seconds for each. Linux:
                 device/timeout and the driver of the virtual SCSI and SATA disks (virtio-blk
                 has no command timeout); Windows: TimeOutValue of the Disk service. A guest without an
                 agent that answers is left unchecked with the reason, never the whole call
  apply()        raises them, never lowers one: on Linux a udev rule for the virtual disks
                 below the value plus such disks there now, on Windows TimeOutValue, which the
                 disk driver reads when it starts. Read back afterwards; only what reads back
                 counts as done. No new command goes into a guest once the call has given up
                 on it; one that Proxmox VE took and that did not report back as set (no answer,
                 an agent error, an answer that cannot be read) is said to be unconfirmed, and
                 may still finish after the answer
  items()        the status (ocfs2_eval._ITEM_MODULES): an info item until a check ran for
                 the domain, then a warning naming the guests that read less than recommended

Nothing from a request goes into a guest command but a whole number this module works out
(and the udev match for the numbers below it); the scripts are fixed text. What the checks
read lives in this process, like the status.
"""

import logging
import math
import re
import threading
import time
from urllib.parse import quote

from pegaprox.core import ha, ocfs2_eval, ocfs2_files, ocfs2_state
from pegaprox.utils.audit import log_audit

log = logging.getLogger(__name__)

KEY = 'ocfs2_guest_timeouts'
FLOOR_S = 180
MARGIN_S = 60
RECOMMENDED_MAX = 3600
LINUX_DEFAULT_S = 30
WINDOWS_DEFAULT_S = 60
GUESTS_MAX = 50
FANOUT = 8
GUEST_DEADLINE = 25
CALL_BUDGET = 150
# a change goes into a guest only while this much of the call is left: the command, its read
# back and the answer have to fit before the call gives up on the guest
WRITE_ROOM = 15
API_TIMEOUT = 10
POLL_EVERY = 0.5
OUT_MAX = 64 * 1024
DISKS_MAX = 256
UNCHECKED_MAX = 500
KEPT_GUESTS = 20000
KEPT_DOMAINS = 512

RULE_FILE = '/etc/udev/rules.d/60-pegaprox-disk-timeout.rules'
DISK_SERVICE = r'HKLM\SYSTEM\CurrentControlSet\Services\Disk'

# reads only: the SCSI and virtio-blk disks the guest kernel has, the timeout, the driver of
# the controller (the SCSI host two levels up) and the model of each
READ_LINUX = r'''for d in /sys/block/sd* /sys/block/vd*; do
  [ -e "$d" ] || continue
  n=${d##*/}
  case $n in
    vd*) printf 'virtio %s\n' "$n" ;;
    *)
      t=$(cat "$d/device/timeout" 2>/dev/null) || t=
      h=
      for p in "$d"/device/../../scsi_host/host*/proc_name; do
        [ -r "$p" ] && { read -r h < "$p" || h=; }
        break
      done
      case $h in *[!A-Za-z0-9_.-]*) h= ;; esac
      m=$(cat "$d/device/model" 2>/dev/null) || m=
      printf 'scsi %s %s %s %s\n' "$n" "${t:--}" "${h:--}" "$m" ;;
  esac
done
echo end
'''

# $1 is the timeout in seconds, $2 the udev match for the whole numbers below it
# (udev_below); nothing else goes in. The rule covers the virtual disks QEMU gives a guest
# (SCSI and SATA alike report this model) and only while their timeout is below $1, so a
# longer one another rule or an admin set stays; a passed-through disk keeps its own
WRITE_LINUX = r'''n=$1
below=$2
case $n in ''|*[!0-9]*) echo 'refused the timeout is no number'; exit 2 ;; esac
case $below in ''|*[!]0-9[\|-]*) echo 'refused the match is no pattern of numbers'; exit 2 ;; esac
f=__RULE__
d=${f%/*}
[ -d "$d" ] || mkdir -p "$d" || { echo 'failed no rules directory'; exit 1; }
if ! { printf '%s\n' '# PegaProx: how long the kernel waits for a virtual disk, so I/O outlasts the failure of a host of the shared datastore' \
  "ACTION==\"add|change\", SUBSYSTEM==\"scsi\", ATTR{type}==\"0\", ATTR{model}==\"QEMU HARDDISK*\", ATTR{timeout}==\"$below\", ATTR{timeout}=\"$n\"" > "$f.tmp" && mv -f "$f.tmp" "$f"; }; then
  rm -f "$f.tmp"
  echo 'failed the rule could not be written'
  exit 1
fi
for x in /sys/block/sd*; do
  [ -w "$x/device/timeout" ] || continue
  m=$(cat "$x/device/model" 2>/dev/null) || m=
  case $m in
    'QEMU HARDDISK'*)
      t=$(cat "$x/device/timeout" 2>/dev/null) || t=
      case $t in ''|*[!0-9]*) continue ;; esac
      [ "$t" -lt "$n" ] || continue
      echo "$n" > "$x/device/timeout" 2>/dev/null || echo "failed ${x##*/}" ;;
  esac
done
if command -v udevadm >/dev/null 2>&1; then udevadm control --reload-rules >/dev/null 2>&1 || true; fi
echo written
'''.replace('__RULE__', RULE_FILE)

_SCSI_LINE = re.compile(r'^scsi (sd[a-z]{1,4}) ([0-9]{1,7}|-) ([A-Za-z0-9_.-]{1,32}) ?([\x20-\x7e]{0,64})$')
# the guest drivers that never give a command up on a timeout: virtio-scsi resets the timer
WAITS_FOREVER = ('virtio_scsi',)
_VIRTIO_LINE = re.compile(r'^virtio (vd[a-z]{1,4})$')
# reg.exe words its messages in the language of the guest, but the key path, the value names
# and the types it lists are the same in every one
_REG_KEY = re.compile(r'^HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Disk[ \t\r]*$', re.I | re.M)
_REG_VALUE = re.compile(r'^[ \t]+TimeOutValue[ \t]+REG_DWORD[ \t]+0x([0-9A-Fa-f]{1,8})[ \t\r]*$', re.I | re.M)
_REG_NAMED = re.compile(r'^[ \t]+TimeOutValue[ \t]', re.I | re.M)
_VMID_RE = re.compile(r'[1-9][0-9]{0,8}')
_WINDOWS_TYPES = ('wxp', 'w2k', 'w2k3', 'w2k8', 'wvista', 'win7', 'win8', 'win10', 'win11')
_RUNS = 'running'

_lock = threading.Lock()
_kept = {}          # (cluster id, domain) -> {'at', 'recommended_s', 'guests': {vmid: entry}}

_mono = time.monotonic
_sleep = time.sleep


class CheckError(Exception):
    """The whole call cannot go on: the text and the HTTP status for the route."""

    def __init__(self, message, status=502):
        super().__init__(message)
        self.message, self.status = message, status


class _Skip(Exception):
    """One guest left out: its code and why, for the unchecked or failed list."""

    def __init__(self, code, why):
        super().__init__(why)
        self.code, self.why = code, why


# ---------------------------------------------------------------------------
# the number
# ---------------------------------------------------------------------------

def recommended(threshold, budget_s=None):
    """{'recommended_s', 'dead_time_s', 'budget_s', 'budget_measured', 'stall_s'} for a domain
    of that heartbeat threshold; budget_s the measured path budget, None when not known."""
    if type(threshold) is not int or threshold < 2:
        return {'recommended_s': FLOOR_S, 'dead_time_s': None, 'budget_s': None, 'budget_measured': False,
                'stall_s': None}
    dead = ocfs2_eval.dead_time(threshold)
    measured = isinstance(budget_s, (int, float)) and not isinstance(budget_s, bool) and budget_s >= 0
    budget = int(math.ceil(budget_s)) if measured else dead
    stall = dead + budget
    return {'recommended_s': min(RECOMMENDED_MAX, max(FLOOR_S, stall + MARGIN_S)), 'dead_time_s': dead,
            'budget_s': budget, 'budget_measured': measured, 'stall_s': stall}


def udev_below(n):
    """A udev match for the whole numbers 0 to n-1 as sysfs prints them (no leading zero):
    alternatives split by '|', each digits and digit ranges. The rule raises a timeout only
    while it matches."""
    if type(n) is not int or n < 1:
        raise ValueError('a whole number from 1')
    s, parts = str(n), []
    for length in range(1, len(s)):
        parts.append('[0-9]' if length == 1 else '[1-9]' + '[0-9]' * (length - 1))
    for i, ch in enumerate(s):
        lo, hi = (1 if i == 0 and len(s) > 1 else 0), int(ch) - 1
        if hi < lo:
            continue
        parts.append(s[:i] + (str(lo) if lo == hi else f'[{lo}-{hi}]') + '[0-9]' * (len(s) - i - 1))
    return '|'.join(parts)


def _wwids(domain):
    return set(domain.get('hb_wwids') or []) | {s['wwid'] for s in domain.get('datastores') or [] if s.get('wwid')}


def basis_for(cid, d):
    """recommended() of a managed domain row: the budget the last look measured, else none."""
    try:
        from pegaprox.background import ocfs2_health
        v = ((ocfs2_health.cached(cid, d['name']) or {}).get('views') or {}).get(KEY)
    except Exception:
        v = None
    if isinstance(v, dict) and v.get('dead_time_s') == recommended(d.get('threshold'))['dead_time_s']:
        return recommended(d.get('threshold'), v.get('budget_s') if v.get('budget_measured') else None)
    return recommended(d.get('threshold'))


# ---------------------------------------------------------------------------
# what the checks found, kept per domain
# ---------------------------------------------------------------------------

def _keep(cid, name, rec, rows, at=None):
    """Note what a check or a change read back; rows {vmid: entry}."""
    at = time.time() if at is None else at
    with _lock:
        e = _kept.get((cid, name))
        if e is None:
            if len(_kept) >= KEPT_DOMAINS:
                _kept.pop(min(_kept, key=lambda k: _kept[k]['at']))
            e = _kept[(cid, name)] = {'at': at, 'recommended_s': rec, 'guests': {}}
        e['at'], e['recommended_s'] = at, rec
        for vmid, row in rows.items():
            e['guests'][vmid] = dict(row, at=at)
        over = len(e['guests']) - KEPT_GUESTS
        if over > 0:
            for vmid in sorted(e['guests'], key=lambda v: e['guests'][v]['at'])[:over]:
                e['guests'].pop(vmid, None)


def kept(cid, name):
    with _lock:
        e = _kept.get((cid, name))
        return None if e is None else {'at': e['at'], 'recommended_s': e['recommended_s'],
                                       'guests': {v: dict(r) for v, r in e['guests'].items()}}


def forget(cid=None, name=None):
    with _lock:
        for k in [k for k in _kept if (cid is None or k[0] == cid) and (name is None or k[1] == name)]:
            _kept.pop(k, None)


# ---------------------------------------------------------------------------
# the status
# ---------------------------------------------------------------------------

TITLES = {
    'guest_timeouts_short': 'guests give up on their disks before a node failure is over',
}
INFO_TITLES = {
    'guest_timeouts_unchecked': 'guest disk timeouts not checked',
}


def _stall_text(basis):
    if basis['stall_s'] is None:
        return 'until the failed node is evicted'
    return f"for about {basis['stall_s']} s"


def items(look):
    """(items, unknown, view, carry) of one look; see the module text."""
    d = look.domain
    if not look.managed:
        return [], [], None, {}
    budget = ocfs2_eval.effective_budget(look.readable, _wwids(d) or None)
    basis = recommended(d.get('threshold'), budget['budget_s'] if budget['known'] else None)
    rec = basis['recommended_s']
    view = dict(basis, checked_at=None, checked=0, short=0, not_checked=None)
    on = set(look.on_mounts or {})
    vms = None
    if look.guests is not None:
        vms = {g.get('vmid') for g, _k, _v, _o, _s in ocfs2_eval.qemu_drives(look.guests, on)
               if not g.get('template')}
    got = kept(d.get('cluster_id'), d.get('cluster_name'))
    if got is None:
        return [ocfs2_eval.item(
            'guest_timeouts_unchecked', 'info',
            f'The disk timeouts inside the guests on these datastores have not been checked by this PegaProx yet. '
            f'When a node of the domain fails, guests on the other nodes can wait {_stall_text(basis)} for their '
            f'disks; Linux on a SATA, IDE or LSI controller gives up after {LINUX_DEFAULT_S} s (on VirtIO SCSI or '
            f'VirtIO Block it waits) and Windows after {WINDOWS_DEFAULT_S} s unless that was raised (recommended '
            f'{rec} s).', recommended_s=rec)], [], view, {}
    rows = {v: r for v, r in got['guests'].items() if vms is None or v in vms}
    short = sorted(v for v, r in rows.items() if type(r.get('min_s')) is int and r['min_s'] < rec)
    view.update(checked_at=got['at'], checked=len(rows), short=len(short),
                not_checked=None if vms is None else len(vms - set(rows)))
    out = []
    if short:
        low = min(rows[v]['min_s'] for v in short)
        ids = ', '.join(str(v) for v in short[:8]) + (' ...' if len(short) > 8 else '')
        out.append(ocfs2_eval.item(
            'guest_timeouts_short', 'warning',
            f'{len(short)} guest(s) give up on a disk after {low} s or less, while a node failure can hold their '
            f'disks {_stall_text(basis)} (recommended {rec} s): VM {ids}. Raise the timeout in those guests, or '
            f'let PegaProx set it through their guest agent.',
            vmids=short[:ocfs2_eval.HINT_VMIDS_MAX], count=len(short), recommended_s=rec))
    return out, [], view, {}


def public(view):
    view = view or {}
    return {k: view.get(k) for k in ('recommended_s', 'dead_time_s', 'budget_s', 'budget_measured', 'checked_at',
                                      'checked', 'short')}


# ---------------------------------------------------------------------------
# the guests of a domain
# ---------------------------------------------------------------------------

def _url(mgr, path):
    return f"https://{mgr.host}:{mgr.api_port}/api2/json{path}"


def _left(end):
    return end - _mono()


def _timeout(end):
    left = _left(end)
    if left <= 0:
        raise _Skip('no_time', 'no time was left for it in this call')
    return max(1, min(API_TIMEOUT, int(math.ceil(left))))


def _said(resp):
    try:
        msg = (resp.json() or {}).get('message')
    except Exception:
        msg = None
    msg = ' '.join(str(msg or getattr(resp, 'text', '') or '').split())
    return msg[:200] or f'HTTP {resp.status_code}'


def _data(resp):
    try:
        return (resp.json() or {}).get('data')
    except Exception:
        return None


def _list(mgr, path):
    from pegaprox.background import ocfs2_health
    return ocfs2_health.pve_list(mgr, path, timeout=API_TIMEOUT)


def _domain_guests(mgr, d):
    """({vmid: {'node', 'status', 'name'}}, {PVE storage}) of the VMs with a volume on the
    datastores of `d`. Raises CheckError when a list it needs cannot be read."""
    storages = _list(mgr, '/storage')
    if storages is None:
        raise CheckError('Proxmox VE did not list its storages')
    on = ocfs2_eval.storages_on_mounts(storages, [ocfs2_files.mountpoint(s['storeid']) for s in d['datastores']])
    nodes = [n['node'] for n in d['nodes']]
    vmids = set()
    for sid in sorted(on):
        entry = on[sid].get('entry') or {}
        if ocfs2_eval.storage_disabled(entry):
            continue
        offered = ocfs2_eval.storage_nodes(entry)
        order = [n for n in nodes if not offered or n in offered] + [n for n in nodes if offered and n not in offered]
        got = None
        for n in order[:3]:
            got = _list(mgr, f"/nodes/{quote(n, safe='')}/storage/{quote(str(sid), safe='')}/content")
            if got is not None:
                break
        if got is None:
            raise CheckError(f'The content of the storage {sid} could not be read')
        for v in got:
            vmid = v.get('vmid')
            if v.get('content') == 'images' and isinstance(vmid, (int, str)) and _VMID_RE.fullmatch(str(vmid)):
                vmids.add(int(vmid))
    res = _list(mgr, '/cluster/resources?type=vm')
    if res is None:
        raise CheckError('Proxmox VE did not list the guests of the cluster')
    out = {}
    for r in res:
        v = r.get('vmid')
        if not (isinstance(v, (int, str)) and _VMID_RE.fullmatch(str(v))) or int(v) not in vmids:
            continue
        if r.get('type') != 'qemu' or str(r.get('template') or '0') in ('1', 'True', 'true'):
            continue
        node = r.get('node')
        if not (isinstance(node, str) and ocfs2_state.NODE_RE.fullmatch(node)):
            continue
        name = r.get('name') if isinstance(r.get('name'), str) else ''
        out[int(v)] = {'node': node, 'status': r.get('status') if isinstance(r.get('status'), str) else None,
                       'name': name[:64]}
    return out, set(on)


def _agent_on(cfg):
    v = str((cfg or {}).get('agent') or '0').strip()
    return v.startswith('1') or 'enabled=1' in v


def _drives_on(cfg, storages):
    out = []
    for key, val in sorted((cfg or {}).items()):
        if not isinstance(val, str) or not ocfs2_eval.DISK_KEY.match(key):
            continue
        vol, opts = ocfs2_eval.drive_options(val)
        if opts.get('media') != 'cdrom' and ':' in vol and vol.split(':', 1)[0] in storages:
            out.append(key)
    return out


def _refusal(resp, what):
    said = _said(resp)
    low = said.lower()
    if 'agent is not running' in low or ('guest agent' in low and 'not' in low):
        return _Skip('agent_silent', f'the guest agent does not answer: {said}')
    if 'not running' in low:
        return _Skip('not_running', f'the guest does not run: {said}')
    if 'disabled' in low or 'not allowed' in low:
        return _Skip('exec_blocked', f'the guest agent runs no commands: {said}')
    return _Skip('agent_error', f'{what} failed: {said}')


def _get(mgr, path, end, params=None):
    kw = {'timeout': _timeout(end)}
    if params:
        kw['params'] = params
    try:
        return mgr._api_get(_url(mgr, path), **kw)
    except Exception as e:
        raise _Skip('unreadable', f'Proxmox VE gave no answer ({type(e).__name__})')


def _start_exec(mgr, path, argv, timeout, read):
    if read:
        # a fixed script that reads sysfs or the registry and writes nothing
        with ha.reading():
            return mgr._api_post(_url(mgr, path), data={'command': list(argv)}, timeout=timeout)
    return mgr._api_post(_url(mgr, path), data={'command': list(argv)}, timeout=timeout)


def _exec(mgr, base, argv, end, read, sent=None):
    """(exitcode, out, err) of a command the guest agent ran to its end. Raises _Skip. sent,
    a list, gets True once Proxmox VE took the command: from then on the guest may run it."""
    try:
        resp = _start_exec(mgr, f'{base}/agent/exec', argv, _timeout(end), read)
    except _Skip:
        raise
    except Exception as e:
        raise _Skip('unreadable', f'Proxmox VE gave no answer ({type(e).__name__})')
    if resp.status_code != 200:
        raise _refusal(resp, 'the command in the guest')
    if sent is not None:
        sent.append(True)
    pid = (_data(resp) or {}).get('pid') if isinstance(_data(resp), dict) else None
    if type(pid) is not int:
        raise _Skip('agent_error', 'the guest agent started no command')
    while True:
        r = _get(mgr, f'{base}/agent/exec-status', end, params={'pid': pid})
        if r.status_code != 200:
            raise _refusal(r, 'reading the command back')
        st = _data(r) if isinstance(_data(r), dict) else {}
        if st.get('exited'):
            if st.get('out-truncated'):
                raise _Skip('agent_error', 'the guest agent cut the answer short')
            code = st.get('exitcode')
            return (code if type(code) is int else None, str(st.get('out-data') or '')[:OUT_MAX],
                    str(st.get('err-data') or '')[:OUT_MAX])
        if _left(end) <= POLL_EVERY:
            raise _Skip('no_time', 'the command in the guest did not end in time')
        _sleep(POLL_EVERY)


def _os_of(mgr, base, cfg, end):
    """'linux' or 'windows' as the guest agent tells, the VM's OS type standing in where it
    names none. Asking it is also how a guest without an agent that answers shows."""
    r = _get(mgr, f'{base}/agent/get-osinfo', end)
    if r.status_code != 200:
        raise _refusal(r, 'asking the guest agent')
    res = (_data(r) or {}).get('result') if isinstance(_data(r), dict) else None
    aid = str((res or {}).get('id') or '').lower() if isinstance(res, dict) else ''
    ostype = str((cfg or {}).get('ostype') or '').lower()
    if aid == 'mswindows' or (not aid and ostype in _WINDOWS_TYPES):
        return 'windows'
    if aid in ('freebsd', 'netbsd', 'openbsd', 'solaris', 'illumos') or ostype in _WINDOWS_TYPES + ('solaris',):
        raise _Skip('os_unknown', f'only Linux and Windows guests are read (the guest says {aid or ostype})')
    return 'linux'


def parse_linux(out):
    """[{'dev', 'seconds', 'kind', 'driver'}] of READ_LINUX's answer: kind scsi (a virtual disk
    QEMU gives the guest on a controller whose driver gives up: SATA, IDE, LSI), virtio-scsi
    (the same on VirtIO SCSI, which waits), virtio (virtio-blk, no command timeout: seconds
    None) or other (a disk the rule leaves alone). Raises _Skip when the answer is cut or odd."""
    lines = [ln.rstrip('\r') for ln in str(out or '').split('\n')]
    while lines and not lines[-1]:
        lines.pop()
    if not lines or lines[-1] != 'end':
        raise _Skip('agent_error', 'the answer of the guest did not come to its end')
    disks = []
    for ln in lines[:-1]:
        m, v = _SCSI_LINE.match(ln), _VIRTIO_LINE.match(ln)
        if v:
            disks.append({'dev': v.group(1), 'seconds': None, 'kind': 'virtio', 'driver': 'virtio_blk'})
        elif m:
            secs = None if m.group(2) == '-' else int(m.group(2))
            driver = None if m.group(3) == '-' else m.group(3)
            kind = 'other'
            if m.group(4).strip().startswith('QEMU HARDDISK'):
                kind = 'virtio-scsi' if driver in WAITS_FOREVER else 'scsi'
            disks.append({'dev': m.group(1), 'seconds': secs, 'kind': kind, 'driver': driver})
        else:
            raise _Skip('agent_error', 'the guest answered a line PegaProx does not read')
        if len(disks) > DISKS_MAX:
            raise _Skip('agent_error', 'the guest lists more disks than PegaProx reads')
    if len({x['dev'] for x in disks}) != len(disks):
        raise _Skip('agent_error', 'the guest names a disk twice')
    return disks


def parse_windows(code, out, err):
    """(seconds, set) of `reg query` of the Disk service key: TimeOutValue, or Windows' default
    when the key lists no such value. Only a whole listing counts (exit 0 and the key's own
    line); a missing value is never told from an error message, which reg.exe words in the
    language of the guest. Raises _Skip for any other answer."""
    text = str(out or '')
    if code != 0 or not _REG_KEY.search(text):
        raise _Skip('agent_error', f'the registry of the guest could not be read (exit {code})')
    m = _REG_VALUE.search(text)
    if m:
        return int(m.group(1), 16), True
    if _REG_NAMED.search(text):
        raise _Skip('agent_error', 'TimeOutValue of the guest is no REG_DWORD')
    return WINDOWS_DEFAULT_S, False


def _verdict(osname, disks, rec):
    """(ok, reason, min_s) of what a guest read."""
    if osname == 'windows':
        s = disks[0]['seconds']
        return s >= rec, None if s >= rec else f'TimeOutValue is {s} s, below {rec} s', s
    counted = [x for x in disks if x['kind'] == 'scsi']
    unread = [x['dev'] for x in counted if x['seconds'] is None]
    if unread:
        return False, f"the timeout of {', '.join(unread)} could not be read", \
            min((x['seconds'] for x in counted if x['seconds'] is not None), default=None)
    if not counted:
        if any(x['kind'] == 'virtio-scsi' for x in disks):
            return True, ('VirtIO disks only: the guest waits for them however long a node failure holds them '
                          '(virtio-scsi starts its timeout again, virtio-blk has none)'), None
        return True, 'virtio-blk only: these disks have no command timeout', None
    low = min(x['seconds'] for x in counted)
    below = [x['dev'] for x in counted if x['seconds'] < rec]
    if below:
        return False, f"{len(below)} of {len(counted)} disk(s) give up after {low} s, below {rec} s", low
    return True, None, low


def _read(mgr, base, osname, end):
    if osname == 'windows':
        code, out, err = _exec(mgr, base, ['reg', 'query', DISK_SERVICE], end, True)
        secs, set_ = parse_windows(code, out, err)
        return [{'dev': 'TimeOutValue', 'seconds': secs, 'kind': 'registry', 'set': set_}]
    code, out, _err = _exec(mgr, base, ['/bin/sh', '-c', READ_LINUX], end, True)
    if code != 0:
        raise _Skip('agent_error', f'the disks of the guest could not be read (exit {code})')
    disks = parse_linux(out)
    if not disks:
        raise _Skip('no_disks', 'the guest lists no SCSI, SATA or virtio-blk disk')
    if all(x['kind'] == 'other' for x in disks):
        # MK Dec 2026 - a disk PegaProx cannot tell (no QEMU HARDDISK, no virtio) is no
        # "virtio-blk only": nothing here says how long the guest waits
        raise _Skip('no_disks', 'the guest lists no disk PegaProx can tell: none of QEMU (SCSI or SATA) and none '
                                'on virtio-blk')
    return disks


def _guest(mgr, vmid, where, storages, end):
    """(base path, config, os) of a running VM with a disk on `storages` and an agent that
    answers. Raises _Skip."""
    node = where['node']
    base = f"/nodes/{quote(node, safe='')}/qemu/{vmid}"
    r = _get(mgr, f'{base}/config', end)
    cfg = _data(r) if r.status_code == 200 else None
    if not isinstance(cfg, dict):
        raise _Skip('unreadable', 'its config could not be read')
    if not _drives_on(cfg, storages):
        raise _Skip('not_on_datastore', 'no disk of it is on a datastore of this domain')
    if not _agent_on(cfg):
        raise _Skip('agent_off', 'the QEMU guest agent is not enabled in its options')
    return base, cfg, _os_of(mgr, base, cfg, end)


class _Window:
    """The part of a call that may still send a change into a guest: until `end`, while
    WRITE_ROOM is left of a guest's own deadline, and never once the call gave up on its
    guests (close). sent: the guests a change went to."""

    def __init__(self, end):
        self.end, self.sent, self.closed = end, set(), False
        self._lock = threading.Lock()

    def claim(self, vmid, end):
        with self._lock:
            if self.closed or _left(end) < WRITE_ROOM:
                return False
            self.sent.add(vmid)
            return True

    def close(self):
        with self._lock:
            self.closed = True
            return set(self.sent)


def _end_of(window):
    end = _mono() + GUEST_DEADLINE
    return end if window is None else min(end, window.end)


def _check_one(mgr, vmid, where, storages, rec, window=None):
    end = _end_of(window)
    try:
        base, _cfg, osname = _guest(mgr, vmid, where, storages, end)
        disks = _read(mgr, base, osname, end)
    except _Skip as s:
        return {'skip': (s.code, s.why)}
    except Exception as e:
        log.warning(f"[OCFS2] disk timeouts of VM {vmid}: {type(e).__name__}: {e}")
        return {'skip': ('unreadable', f'the check broke off ({type(e).__name__})')}
    return {'row': _row(vmid, where, osname, disks, rec)}


def _row(vmid, where, osname, disks, rec):
    ok, reason, low = _verdict(osname, disks, rec)
    return {'vmid': vmid, 'node': where['node'], 'name': where.get('name') or '', 'os': osname,
            'disks': [{k: x.get(k) for k in ('dev', 'seconds', 'kind', 'driver')} for x in disks], 'ok': ok,
            'reason': reason,
            'min_s': low}


def _write(mgr, base, osname, rec, end, sent):
    if osname == 'windows':
        code, _out, _err = _exec(mgr, base, ['reg', 'add', DISK_SERVICE, '/v', 'TimeOutValue', '/t', 'REG_DWORD',
                                             '/d', str(int(rec)), '/f'], end, False, sent)
        if code != 0:
            raise _Skip('write_failed', f'reg add ended with exit {code}')
        return
    code, out, _err = _exec(mgr, base, ['/bin/sh', '-c', WRITE_LINUX, 'pegaprox', str(int(rec)),
                                        udev_below(int(rec))], end, False, sent)
    lines = [ln.strip() for ln in out.split('\n') if ln.strip()]
    bad = [ln for ln in lines if ln.startswith(('failed', 'refused'))]
    if code != 0 or bad or 'written' not in lines:
        raise _Skip('write_failed', bad[0] if bad else f'the script ended with exit {code}')


def _set_one(mgr, vmid, where, storages, rec, window=None):
    window = window or _Window(_mono() + CALL_BUDGET)
    end = _end_of(window)
    sent = []
    try:
        base, _cfg, osname = _guest(mgr, vmid, where, storages, end)
        # a guest that waits long enough already keeps what it has: a longer timeout an admin
        # chose is never shortened to ours
        before = _row(vmid, where, osname, _read(mgr, base, osname, end), rec)
        if before['ok']:
            return {'row': before, 'unchanged': True}
        if not window.claim(vmid, end):
            raise _Skip('no_time', 'too little of the call was left to change it; nothing was sent')
        try:
            _write(mgr, base, osname, rec, end, sent)
            disks = _read(mgr, base, osname, end)
        except _Skip as s:
            # Proxmox VE took the change, or gave no answer to it: the guest may have run it, so
            # nothing that follows is a "not set"
            if sent or s.code in ('no_time', 'unreadable'):
                raise _Skip('unconfirmed', f'the change was sent and did not report back as set ({s.why}); '
                                           f'check the guest again')
            raise
    except _Skip as s:
        return {'skip': (s.code, s.why)}
    except Exception as e:
        log.warning(f"[OCFS2] setting the disk timeouts of VM {vmid}: {type(e).__name__}: {e}")
        if sent:
            return {'skip': ('unconfirmed', f'the change was sent and the check broke off ({type(e).__name__}); '
                                            f'check the guest again')}
        return {'skip': ('write_failed', f'the change broke off ({type(e).__name__})')}
    row = _row(vmid, where, osname, disks, rec)
    if not row['ok']:
        return {'skip': ('not_taken', f"it reads back otherwise: {row['reason']}"), 'row': row}
    return {'row': row}


def _run(mgr, fn, todo, found, storages, rec, window):
    from pegaprox.utils.concurrent import run_per_node
    if not todo:
        return {}
    return run_per_node({v: (lambda vv: fn(mgr, vv, found[vv], storages, rec, window)) for v in todo},
                        max_concurrent=FANOUT, timeout=CALL_BUDGET, whole=True)


def _skipped(vmid, code, why):
    return {'vmid': vmid, 'code': code, 'reason': why}


def _store_row(row):
    return {k: row[k] for k in ('node', 'name', 'os', 'ok', 'min_s')}


def check(mgr, cid, d, guests=None, may=None):
    """The disk timeouts of the running VMs on the datastores of domain row `d`, read now.
    guests: the VM ids to read, every one of the domain when None. may(vmid): whether the
    caller may see that guest; one it may not is left out of the answer. Raises CheckError."""
    basis = basis_for(cid, d)
    rec = basis['recommended_s']
    found, storages = _domain_guests(mgr, d)
    if may is not None:
        found = {v: w for v, w in found.items() if may(v)}
    unchecked = []
    if guests is None:
        pool = sorted(found)
    else:
        pool = []
        for v in guests:
            if v in found:
                pool.append(v)
            else:
                unchecked.append(_skipped(v, 'not_on_datastore',
                                          'no VM of this cluster with a disk on the datastores of this domain'))
    running = []
    for v in pool:
        if found[v]['status'] == _RUNS:
            running.append(v)
        else:
            unchecked.append(_skipped(v, 'not_running', 'it does not run: the guest agent answers only then'))
    before = (kept(cid, d['name']) or {}).get('guests') or {}
    # the guests never read come first, then those read longest ago
    running.sort(key=lambda v: (v in before, (before.get(v) or {}).get('at') or 0, v))
    todo, over = running[:GUESTS_MAX], running[GUESTS_MAX:]
    for v in over:
        unchecked.append(_skipped(v, 'over_limit', f'more than {GUESTS_MAX} running guests: name it in another '
                                                   f'call'))
    window = _Window(_mono() + CALL_BUDGET)
    got = _run(mgr, _check_one, todo, found, storages, rec, window)
    window.close()
    checked, rows = [], {}
    for v in todo:
        res = got.get(v)
        if not isinstance(res, dict):
            unchecked.append(_skipped(v, 'no_time', 'no time was left for it in this call'))
        elif 'row' in res:
            checked.append(res['row'])
            rows[v] = _store_row(res['row'])
        else:
            unchecked.append(_skipped(v, *res['skip']))
    _keep(cid, d['name'], rec, rows)
    unchecked.sort(key=lambda u: u['vmid'])
    return {'domain': d['name'], 'recommended_s': rec,
            'basis': {k: basis[k] for k in ('dead_time_s', 'budget_s', 'budget_measured', 'stall_s')},
            'checked': sorted(checked, key=lambda c: c['vmid']), 'unchecked': unchecked[:UNCHECKED_MAX],
            'unchecked_more': max(0, len(unchecked) - UNCHECKED_MAX)}


def apply(mgr, cid, d, vmids, user='', ip=None):
    """Set the disk timeout of the listed VMs to the recommended one through their guest agent,
    each audited. {'domain', 'recommended_s', 'done', 'failed' [{vmid, code, reason}],
    'restart_needed', 'unchanged'}: Windows reads TimeOutValue when its disk driver starts;
    unchanged are guests done that waited long enough before. A failed guest of code
    unconfirmed got the change and did not report back as set. No new command goes out after
    this returns, but one the guest agent took already may still finish: such a guest can
    change after the answer and is to be read again. Raises CheckError."""
    basis = basis_for(cid, d)
    rec = basis['recommended_s']
    found, storages = _domain_guests(mgr, d)
    label = getattr(getattr(mgr, 'config', None), 'name', None) or cid
    failed, todo = [], []
    for v in vmids:
        if v not in found:
            failed.append(_skipped(v, 'not_on_datastore', 'no VM of this cluster with a disk on the datastores of '
                                                          'this domain'))
        elif found[v]['status'] != _RUNS:
            failed.append(_skipped(v, 'not_running', 'it does not run: the guest agent answers only then'))
        else:
            todo.append(v)
    window = _Window(_mono() + CALL_BUDGET)
    got = _run(mgr, _set_one, todo, found, storages, rec, window)
    # from here on no new command goes out; one the guest agent took already may still finish, so a
    # guest whose answer did not come in time is unconfirmed
    sent = window.close()
    done, restart, kept_as, rows = [], [], [], {}
    for v in todo:
        res = got.get(v)
        if not isinstance(res, dict):
            failed.append(_skipped(v, 'unconfirmed', 'the change was sent and no answer came in time; check the '
                                                     'guest again') if v in sent else
                          _skipped(v, 'no_time', 'no time was left for it in this call; nothing was sent'))
            continue
        if 'row' in res:
            rows[v] = _store_row(res['row'])
        if 'skip' in res:
            failed.append(_skipped(v, *res['skip']))
            continue
        done.append(v)
        if res.get('unchanged'):
            kept_as.append(v)
        elif res['row']['os'] == 'windows':
            restart.append(v)
    _keep(cid, d['name'], rec, rows)
    for v in sorted(vmids):
        f = next((x for x in failed if x['vmid'] == v), None)
        where = found.get(v) or {}
        if v in kept_as:
            text = f"VM {v} on {where.get('node')}: disk timeout left as it is, {rows[v]['min_s'] or 'none'} s " \
                   f"against {rec} s"
        elif f is None:
            how = 'TimeOutValue, read when the guest starts next' if v in restart else 'a udev rule and the disks there now'
            text = f"VM {v} on {where.get('node')}: disk timeout set to {rec} s ({how})"
        elif f['code'] == 'unconfirmed':
            text = f"VM {v} on {where.get('node')}: disk timeout change to {rec} s sent, not confirmed ({f['reason']})"
        else:
            text = f"VM {v}: disk timeout not set to {rec} s ({f['code']}: {f['reason']})"
        log_audit(user or 'system', 'ocfs2.guest.timeout', f'OCFS2 domain {d["name"]}: {text}', ip_address=ip,
                  cluster=label, cluster_id=cid)
    failed.sort(key=lambda f: f['vmid'])
    return {'domain': d['name'], 'recommended_s': rec, 'done': sorted(done), 'failed': failed,
            'restart_needed': sorted(restart), 'unchanged': sorted(kept_as)}
