# -*- coding: utf-8 -*-
"""
PegaProx guest search index - the MAC addresses, notes and configured IPs of every
guest, for the global search and the command palette.

MK Oct 2026 - /cluster/resources carries names, ids and the agent's IPs, but no MAC
and no description; those are in each guest's own config, which PVE only hands out
one guest at a time. So the index is fed from config reads that happen anyway (the
drift scanner's sweep, a config opened in the UI) and topped up by a slow refresher
with a fixed budget per pass: guests it has never seen first, then those whose list
an export would not hand out (see below), then the oldest. A large estate fills in
over a while instead of costing one request per guest at once.

In memory only. A description can hold anything; it stays where the config came
from, and the search hands it out under the same per-guest check as the config.

An entry is keyed by the guest id, and PVE gives a freed id to the next new guest. So
an entry keeps the name its config had, and an entry whose guest now goes by another
name is not handed out and is read again first. A list the index read before the guest
last started, or while the guest was in another state, is not handed out either
(ran_before, other_state): the guest that has the id now may be another one, going by
the same name or by none. PegaProx drops the entry itself where it deletes a guest or
puts a new one on an id.

MK Dec 2026 (#1404) - an entry also holds the volumes the config names (disks), for
the guest inventory that lists every disk. The same configs, no extra read. An export
that asks for the disks tops the index up first (top_up): guests without a usable list
(never asked about, a read that failed, or a list it would not hand out: read from a
guest of another name, before the guest last started or moved, or while it was in
another state), then those with the oldest lists, at most DISKS_BUDGET of them and no
new read after DISKS_DEADLINE seconds. A guest asked about less than DISKS_FRESH seconds
ago is normally left alone, so many exports do not multiply the reads; one whose list
would not be handed out is asked at once, unless a read aimed at that very guest failed
within DISKS_FRESH. The export costs one read per cluster plus at most DISKS_BUDGET. A
guest whose config changed since the index read it is listed as it was until it is read
again: by an export that reaches it within the budget, or by the refresher once the
entry is older than STALE_AFTER, an hour, and a pass has budget left for it (in a large
estate later).

A guest that moved to another node is not told from a new guest on its id. A live
migration, an HA relocate or an evacuation starts a new process on the target, so the
uptime the resource list shows begins again, as for a guest started anew, and nothing
else in the list (no creation time, no process id) carries over. The cluster task list
names a migration only while it is among the last few tasks of its node, too few after
a node was emptied. So a moved guest is read again before its disks are handed out: an
export reads it first, and the refresher reads every guest whose list an export would
not hand out right after the ones it never read, each at most once per DISKS_FRESH.
Both judge a list by one rule (stands_for), against the moment their guest list came:
the uptime a list shows is that of the moment, however old the list is when it is
judged. The refresher's list may be a copy the manager kept, up to LIST_MAX_AGE old
and taken as that old where the manager does not say when it came; a move it does not
show yet is seen once the list is renewed.
"""

import re
import time
import logging
import functools
import threading

from pegaprox.globals import cluster_managers
from pegaprox.core import ha

# a pass every PASS_SECONDS reads at most PASS_BUDGET configs over all clusters and
# stops after PASS_DEADLINE seconds whatever it got through
PASS_SECONDS = 30
PASS_BUDGET = 50
PASS_DEADLINE = 20
READ_TIMEOUT = 8
# an entry older than this is read again when a pass has budget left
STALE_AFTER = 3600
# the guest list a pass works from may be this old
LIST_MAX_AGE = 300
NOTES_MAX = 2048
# an export that asks for the disks reads at most this many configs itself, and starts
# no new read after this many seconds (one read takes at most READ_TIMEOUT)
DISKS_BUDGET = 100
DISKS_DEADLINE = 15
# an export asks about a guest again only this long after its last ask, a read or a
# failed one, so many exports do not multiply the reads. A guest whose list it would not
# hand out is asked at once, unless a read aimed at that very guest failed within this.
# The refresher reads such a guest at most once in this long too
DISKS_FRESH = 300
# a list read before the guest last started may be another guest's (PVE gives a freed id
# to the next new guest). A guest whose run began no more than this after the read still
# counts as running since before it: the uptime a guest list shows lags a little behind.
# An export and the refresher judge the uptime against the moment their list came
# (stands_for), so the age of a list adds nothing to this
RESTART_SLACK = 120
# at most this many volumes of one guest are kept, a bound against a config made up of
# thousands of keys. More than any guest of Proxmox VE can name: a container takes its
# root filesystem, 256 mount points and 256 unused volumes (513), a VM 59 drives and 256
# unused volumes. A list cut here lacks volumes the guest no longer uses only, which
# come last
VOLUMES_MAX = 1024
# MK Jan 2027 - the cluster writes the config and what the index takes from it stays in
# memory per guest. Proxmox VE knows net0 to net31 and ipconfig0 to ipconfig31, and one of
# those lines holds a MAC, an ip= and an ip6= well inside LINE_MAX: a line is scanned that
# far and gives at most LINE_ADDRESSES of each. The stored name is cut at LINE_MAX too
LINE_MAX = 1024
LINE_ADDRESSES = 4

_NET_KEY = re.compile(r'net[0-9]{1,2}')
# how a guest that sets no name is listed: 'VM 101', or 'CT102' for a container
_STAND_IN = re.compile(r'(vm|ct) ?(\d+)')
_IPCONFIG_KEY = re.compile(r'ipconfig([0-9]{1,2})')
# the config keys that name a volume: a VM's drives, its EFI and TPM volumes and the
# ones it no longer uses; a container's root filesystem and its mount points. No key
# of Proxmox counts further than six digits
_VOLUME_KEY = {
    'qemu': re.compile(r'(?:ide|sata|scsi|virtio|efidisk|tpmstate|unused)\d{1,6}'),
    'lxc': re.compile(r'rootfs|(?:mp|unused)\d{1,6}'),
}
# a storage id the way Proxmox accepts one: a letter, then letters, digits, '-', '_' or
# '.', a letter or a digit last. A path (/dev/..., a directory) never fits one
_STORAGE_ID = re.compile(r'[A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9]')
# the name of a volume as Proxmox writes one: up to 255 of letters, digits, '.', '_',
# '-' and '/'. A volume of another name is kept without it, so nothing a config holds
# reaches a spreadsheet unchecked
_VOLUME_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._/-]{0,254}')
# a size the way Proxmox parses one (parse_size of pve-common): a number and K, M, G or
# T, each with an optional iB. No unit is bytes, and the units count by 1024. A number
# of more than 18 digits is taken as none
_SIZE = re.compile(r'(\d{1,18}(?:\.\d{1,10})?)([KMGT](?:iB)?)?')
_UNIT = {'K': 1, 'M': 2, 'G': 3, 'T': 4}
_MAC = re.compile(r'(?<![0-9A-Fa-f])[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}(?![0-9A-Fa-f])')
_MAC_SEP = re.compile(r'[\s:.\-]')
_HEX = re.compile(r'[0-9a-f]+')
_DIGITS_AND_DOTS = re.compile(r'[\d.]+')
_NOT_AN_ADDRESS = ('dhcp', 'auto', 'manual')

_lock = threading.Lock()
_index = {}    # cluster_id -> {(vm_type, vmid): entry}
_reading = set()   # (cluster_id, key) of the configs a read is under way for
_thread = None


def normalize_mac(text):
    """The hex digits of a MAC address, lower case: separators and case do not count."""
    return _MAC_SEP.sub('', str(text or '')).lower()


@functools.lru_cache(maxsize=256)
def mac_needle(query, prefixed=False):
    """What a query looks for among the MAC addresses, or None when it cannot be a part of one.

    With mac: in front anything of two hex digits on. Without, the query has to look the
    part: four hex digits at least, and not an IP address or a guest id (digits and dots
    only, or an IPv6 address with ::), which would otherwise find a MAC that happens to
    contain the same digits."""
    q = str(query or '').strip().lower()
    hexed = normalize_mac(q)
    if not hexed or not _HEX.fullmatch(hexed):
        return None
    if prefixed:
        return hexed if len(hexed) >= 2 else None
    if '::' in q or _DIGITS_AND_DOTS.fullmatch(q):
        return None
    return hexed if len(hexed) >= 4 else None


def _addresses(value, keys):
    out = []
    for part in str(value or '').split(','):
        key, _, val = part.strip().partition('=')
        if key in keys and val and val.lower() not in _NOT_AN_ADDRESS:
            out.append(val.split('/')[0])
            if len(out) >= LINE_ADDRESSES:
                break
    return out


def _in_order(key):
    # net2 before net10. A key of more digits than Proxmox writes sorts by its text:
    # int() refuses a number of thousands of digits
    m = re.match(r'(\D*)(\d{1,18})$', key)
    return (m.group(1), int(m.group(2))) if m else (key, -1)


def parse_config(vm_type, cfg):
    """{'macs': [(net, MAC as configured, normalized)], 'ips': [(net, ip)], 'notes': str,
    'disks': [{'slot', 'storage', 'volume', 'size_bytes'}], 'disks_partial': bool} of a
    guest config as /config returns it. Container NICs carry hwaddr= and ip=/ip6= on the
    netN line, a VM the MAC after its model and its static addresses in the cloud-init
    ipconfigN."""
    macs, ips = [], []
    if not isinstance(cfg, dict):
        cfg = {}
    nics = [k for k in cfg if isinstance(k, str) and (_NET_KEY.fullmatch(k) or _IPCONFIG_KEY.fullmatch(k))]
    for key in sorted(nics, key=_in_order):
        value = cfg.get(key)
        if not isinstance(value, str):
            continue
        value = value[:LINE_MAX]
        if _NET_KEY.fullmatch(key):
            for mac in _MAC.findall(value)[:LINE_ADDRESSES]:
                macs.append((key, mac.upper(), normalize_mac(mac)))
            if vm_type == 'lxc':
                ips.extend((key, ip) for ip in _addresses(value, ('ip', 'ip6')))
            continue
        m = _IPCONFIG_KEY.fullmatch(key)
        if m and vm_type == 'qemu':
            ips.extend((f'net{m.group(1)}', ip) for ip in _addresses(value, ('ip', 'ip6')))
    notes = cfg.get('description')
    # MK Dec 2026 (#1225) - the Notes column says so where the index kept only the start
    cut = isinstance(notes, str) and len(notes) > NOTES_MAX
    notes = notes[:NOTES_MAX] if isinstance(notes, str) else ''
    disks, partial = _volumes(vm_type, cfg)
    return {'macs': macs, 'ips': ips, 'notes': notes, 'notes_lc': notes.lower(), 'notes_cut': cut,
            'disks': disks, 'disks_partial': partial}


def size_bytes(text):
    """A size as a config writes it, in bytes; None where it names none. The number
    comes first, so '32G' and '32' are both read and a unit is not required."""
    m = _SIZE.fullmatch(str(text or '').strip())
    if not m:
        return None
    whole, _, frac = m.group(1).partition('.')
    scale = 1024 ** _UNIT[m.group(2)[0]] if m.group(2) else 1
    return int(whole + frac) * scale // 10 ** len(frac)


def _drives_first(key):
    # a container's root filesystem first, then the drives in the order of their keys and
    # the volumes a guest no longer uses after them
    return (key.startswith('unused'), key != 'rootfs') + _in_order(key)


def parse_volumes(vm_type, cfg):
    """The volumes a guest config names on a storage: a container's root filesystem
    first, the drives in the order of their keys and after them the ones the guest no
    longer uses. [{'slot', 'storage', 'volume', 'size_bytes'}]: a VM's drives with its
    EFI and TPM volumes and the ones it no longer uses, a container's root filesystem
    and its mount points. Left out is what holds no storage volume: a CD-ROM image with
    the cloud-init drive, a device or a directory handed through, 'none'. A volume whose
    name is not one of letters, digits, '.', '_', '-' and '/' is kept with volume None.
    size_bytes is None where the config names no size. Never raises, whatever the
    config holds."""
    return _volumes(vm_type, cfg)[0]


def _volumes(vm_type, cfg):
    """(parse_volumes, partial): partial is True where the list says less than the
    config, a name kept back, a line that is no text, or a list cut at VOLUMES_MAX."""
    out, partial = [], False
    pattern = _VOLUME_KEY.get(vm_type)
    if not isinstance(cfg, dict) or pattern is None:
        return out, partial
    keys = sorted((k for k in cfg if isinstance(k, str) and pattern.fullmatch(k)), key=_drives_first)
    for key in keys:
        value = cfg.get(key)
        if not isinstance(value, str):
            # not a line Proxmox VE writes: what it holds is not known
            partial = True
            continue
        # MK Dec 2026 (#1404) - Proxmox VE takes the volume as the part without '=', wherever it
        # stands in the line, and file= or volume= name the same thing; import-from= is what a
        # new disk is copied from, not the disk
        volume_part, named, options = '', None, []
        for part in value.strip().strip('"').split(','):
            name, sep, val = part.partition('=')
            if not sep and part:
                volume_part = volume_part or part
            elif sep and name.strip().lower() in ('file', 'volume'):
                named = named or val
            else:
                options.append(part)
        storage, _, volume = (volume_part or named or '').partition(':')
        # a CD-ROM image is a file of its storage, not a disk of the guest; a device or a
        # directory handed through fits no storage id, and 'none' names no volume
        if 'media=cdrom' in options or not _STORAGE_ID.fullmatch(storage) or not volume:
            continue
        if not _VOLUME_NAME.fullmatch(volume):
            # a name the export does not hand on (a space, a '+', more than 255 characters,
            # all valid on some storages): the volume counts, its name stays back
            volume, partial = None, True
        if len(out) >= VOLUMES_MAX:
            partial = True
            break
        size = None
        for option in options:
            if option.startswith('size='):
                size = size_bytes(option[5:])
        out.append({'slot': key, 'storage': storage, 'volume': volume, 'size_bytes': size})
    return out, partial


def _config_name(vm_type, cfg):
    # what /cluster/resources shows as the name; '' when the config sets none
    name = cfg.get('hostname' if vm_type == 'lxc' else 'name')
    return name[:LINE_MAX].strip().lower() if isinstance(name, str) else ''


def same_guest(entry, name):
    """False when the entry was read from a guest of another name, which is how a VMID
    that went to a new guest shows. An entry or a row without a name says nothing."""
    known = (entry or {}).get('name')
    # cut where the stored name was cut (_config_name)
    name = str(name or '')[:LINE_MAX].strip().lower()
    return not known or not name or known == name


def notes_of(entry, row, listed_at=None):
    """(state, notes, cut) of the guest a row of the resource list shows, for the Notes
    column of the guest lists. 'ok' with the notes as the index last read them, '' where the
    guest has none, and cut True where they were longer than NOTES_MAX. 'pending' with None
    where the index holds no read of the config yet (never asked, only failed reads) or one
    it would not hand out for this row (stands_for, against `listed_at`, the moment the list
    of the row came): read from a guest of another name, or of none where this one has a
    name, before the guest last started, in another state or on another node. That is how a
    VMID that went to a new guest shows, and the refresher reads such a guest again first.
    MK Dec 2026 (#1225) - the rule the disk export hands out a list by, so the notes of the
    guest that had the id before never reach whoever may see the new one, and 'not read
    yet' is never shown as 'no notes'. A stopped guest made anew on the id outside PegaProx,
    on the same node and under the same name, keeps the old notes until it is read again,
    as it keeps the old disks."""
    entry = entry or {}
    if 'read' not in entry or not stands_for(entry, row, listed_at):
        return 'pending', None, False
    return 'ok', entry.get('notes') or '', bool(entry.get('notes_cut'))


def listed_name(vm_type, vmid, name):
    """The name the guest list goes by for a guest, lower case and without the spaces at
    its ends: the one its config sets, or where it sets none 'VM 101' or 'CT102', which
    the list writes with or without the space. Two names that differ in nothing but a
    space inside them are two names."""
    name = str(name or '').strip().lower()
    stand_in = _STAND_IN.fullmatch(name)
    if stand_in:
        return stand_in.group(1) + stand_in.group(2)
    return name or f"{'ct' if vm_type == 'lxc' else 'vm'}{vmid}"


def lists_as(entry, vm_type, vmid, name):
    """True when the entry is the guest the resource list shows under `name`. Unlike
    same_guest this takes a missing name for what it is, so the entry of a guest that
    had the id before is told apart however either of the two was named."""
    return listed_name(vm_type, vmid, (entry or {}).get('name')) == listed_name(vm_type, vmid, name)


def ran_before(entry, uptime, listed_at=None):
    """True when the entry was read before the guest's run began, so it may hold the
    volumes of a guest that had the id before: a deleted guest's id goes to the next new
    one, named the same or not named at all. The uptime /cluster/resources showed for the
    guest at `listed_at`, the moment the list was taken (time.monotonic(); now where not
    given), is then shorter than the time from the read ('read', which a failed read
    leaves as it is) to that moment by more than RESTART_SLACK. However long ago the
    list was taken, its uptime is that of its moment. A guest that is stopped says
    nothing, nor does an entry without a read."""
    try:
        uptime = float(uptime or 0)
    except (TypeError, ValueError):
        return False
    if uptime <= 0:
        return False
    entry = entry or {}
    at = time.monotonic() if listed_at is None else listed_at
    return uptime + RESTART_SLACK < at - float(entry.get('read', entry.get('at', at)) or at)


def stands_for(entry, row, listed_at=None):
    """True when the list of the entry may be handed out for the guest a row of the
    resource list shows: read from a guest of its name (lists_as), not before its run
    began (ran_before, against `listed_at`, the moment the list of the row was taken)
    and in the state it is in now (other_state). A guest moved to another node since
    the read fails it too, see the head of this module. The one rule an export and the
    refresher judge a list by."""
    row = row if isinstance(row, dict) else {}
    return (lists_as(entry, row.get('type'), row.get('vmid'), row.get('name'))
            and not ran_before(entry, row.get('uptime'), listed_at)
            and not other_state(entry, row.get('status'))
            and not other_node(entry, row.get('node')))


def other_node(entry, node):
    """True when the config of the entry was read on another node than the one the
    resource list shows the guest on. MK Dec 2026 - a move within RESTART_SLACK of the read
    passes the uptime check, and so does a guest made anew on the id on another node. An
    entry that does not know its node (a config read elsewhere) says nothing."""
    seen = (entry or {}).get('node')
    now = str(node or '').strip()
    return bool(seen and now and seen != now)


def other_state(entry, status):
    """True when the resource list shows the guest in another state than at the read:
    it was started or stopped since, or another guest has the id now. A guest that is
    stopped has no uptime to tell by, so here the state does it: an entry read while the
    guest ran is not the stopped guest's. An entry read without its state is not a
    stopped guest's either. The list saying 'unknown', or nothing, says nothing."""
    seen = (entry or {}).get('status')
    now = str(status or '').strip().lower()
    if not now or now == 'unknown':
        return False
    return now == 'stopped' if not seen else seen.strip().lower() != now


def ingest(cluster_id, vm_type, vmid, cfg, status=None, node=None):
    """Take a guest config that was read anyway. `status` is the state the resource list
    showed for the guest at the read (running, stopped): a guest in another state now is
    not trusted with this entry (other_state). `node` is the node the config was read on
    (other_node). Never raises: a caller reads configs for something else and must not
    fail over the index."""
    try:
        if vm_type not in ('qemu', 'lxc') or not isinstance(cfg, dict):
            return
        entry = parse_config(vm_type, cfg)
        entry['name'] = _config_name(vm_type, cfg)
        entry['at'] = entry['read'] = time.monotonic()
        if status:
            entry['status'] = status
        if isinstance(node, str) and node.strip():
            entry['node'] = node.strip()
        with _lock:
            _index.setdefault(cluster_id, {})[(vm_type, int(vmid))] = entry
    except Exception as e:
        logging.debug(f"[guest-index] {cluster_id}/{vm_type}/{vmid} not taken: {e}")


def _mark_tried(cluster_id, key, asked=None):
    """A read that failed: what the entry had stays, and the guest waits for its turn again.
    `asked` is the name the resource list shows for the guest the read aimed at; it lets an
    export see that this very guest was asked a moment ago and not answered."""
    with _lock:
        entries = _index.setdefault(cluster_id, {})
        old = entries.get(key)
        fresh = dict(old or {'macs': [], 'ips': [], 'notes': '', 'notes_lc': '', 'disks': None},
                     at=time.monotonic())
        if asked is not None:
            fresh['asked'] = asked
        entries[key] = fresh


def snapshot(cluster_id):
    """The entries of one cluster, {(vm_type, vmid): entry}. An entry is replaced as a whole
    and never changed in place, so the copy can be read without the lock."""
    with _lock:
        return dict(_index.get(cluster_id) or {})


def forget(cluster_id, keep=None):
    """Drop a cluster, or with keep the entries of guests it no longer has."""
    with _lock:
        if keep is None:
            _index.pop(cluster_id, None)
            return
        entries = _index.get(cluster_id)
        if entries:
            for key in [k for k in entries if k not in keep]:
                del entries[key]


def drop(cluster_id, vm_type, vmid):
    """Forget one guest: it was deleted, or its id now belongs to a new one."""
    try:
        key = (vm_type, int(vmid))
    except (TypeError, ValueError):
        return
    with _lock:
        entries = _index.get(cluster_id)
        if entries:
            entries.pop(key, None)


def clear():
    with _lock:
        _index.clear()


def find(entry, live_ips, query, fields=('ip', 'mac', 'notes'), prefixed=False):
    """(field, value, net) of the first known IP, MAC or note of a guest that holds the query
    (lower case), else None. live_ips are what the guest agent reports right now."""
    for field in fields:
        if field == 'ip':
            for ip in live_ips or ():
                if isinstance(ip, str) and query in ip.lower():
                    return 'ip', ip, None
            for net, ip in (entry or {}).get('ips') or ():
                if query in ip.lower():
                    return 'ip', ip, net
        elif field == 'mac':
            needle = mac_needle(query, prefixed=prefixed)
            if needle:
                for net, mac, flat in (entry or {}).get('macs') or ():
                    if needle in flat:
                        return 'mac', mac, net
        elif field == 'notes':
            at = ((entry or {}).get('notes_lc') or '').find(query)
            if at >= 0:
                return 'notes', notes_excerpt(entry['notes'], at, len(query)), None
    return None


def notes_excerpt(notes, at, length, around=40):
    """The part of a note around a hit, on one line."""
    start, end = max(0, at - around), min(len(notes), at + length + around)
    text = ' '.join(notes[start:end].split())
    return ('...' if start > 0 else '') + text + ('...' if end < len(notes) else '')


# -- the refresher ---------------------------------------------------------------------------

def _row_key(r):
    """(vm_type, vmid) of a row of a guest list, None for a row that names no guest.

    MK Jan 2027 - the cluster writes the list, and a pass goes over every cluster: a VMID
    of a superscript digit passed str.isdigit() and raised in int(), Infinity raised
    OverflowError and a type that is a list could not be hashed, which ended the pass for
    the others too. A VMID counts as an int or as ASCII digits, nothing else."""
    if not isinstance(r, dict):
        return None
    vm_type, vmid = r.get('type'), r.get('vmid')
    if not isinstance(vm_type, str) or vm_type not in ('qemu', 'lxc'):
        return None
    if isinstance(vmid, str) and vmid.isascii() and vmid.isdigit() and len(vmid) <= 9:
        vmid = int(vmid)
    return (vm_type, vmid) if type(vmid) is int else None


def _list_age(mgr, listed):
    """Seconds since `listed`, the guest list get_vm_resources just answered, came from
    Proxmox VE: it may be a copy the manager kept, up to LIST_MAX_AGE old. LIST_MAX_AGE
    where the manager does not say, or keeps another list by now."""
    cached = getattr(mgr, '_vm_resources_cache', None)
    if not (isinstance(cached, tuple) and len(cached) == 2 and cached[1] is listed):
        return LIST_MAX_AGE
    try:
        age = time.time() - float(cached[0])
    except (TypeError, ValueError):
        return LIST_MAX_AGE
    # a wall clock set back since tells nothing
    return min(age, LIST_MAX_AGE) if age >= 0 else LIST_MAX_AGE


def _due(cluster_id, rows, entries, now, listed_at=None):
    """The guests of one cluster to read: those never read first, then those whose list
    an export would not hand out (stands_for: renamed, started, stopped or moved since
    the read) and not asked about for DISKS_FRESH, then the oldest. `listed_at` is the
    moment `rows` came (time.monotonic()); where not given, LIST_MAX_AGE before `now`,
    the oldest list the refresher takes."""
    listed_at = now - LIST_MAX_AGE if listed_at is None else listed_at
    never, other, stale = [], [], []
    for r in rows:
        key, node = _row_key(r), r.get('node')
        # unknown: PVE says so for every guest of a node that is down
        if key is None or not node or r.get('status') == 'unknown':
            continue
        entry = entries.get(key)
        if entry is None:
            never.append((key, node))
        elif (now - entry.get('at', 0) >= DISKS_FRESH and entry.get('disks') is not None
              and not stands_for(entry, r, listed_at)):
            # MK Dec 2026 (#1404) - after a node was emptied every guest it ran has a new
            # uptime: read them now, not an hour later. Judged as an export judges its own
            # list, against the moment this one came, so a guest an export would hold back
            # does not wait for STALE_AFTER
            other.append((key, node))
        elif now - entry.get('at', 0) >= STALE_AFTER:
            stale.append((entry.get('at', 0), key, node))
    stale.sort(key=lambda s: s[0])
    return never + other + [(key, node) for _, key, node in stale]


def _read_config(mgr, cluster_id, key, node, asked=None, status=None):
    """Read one guest config into the index. False when the request got no answer at all,
    None when a read of this guest is under way already: two exports at a time, or an
    export and the refresher, ask Proxmox VE for one config once. `status` is the state
    the resource list shows for the guest, kept with the entry."""
    vm_type, vmid = key
    with _lock:
        # MK Dec 2026 (#1404) - held from before the request until its answer is taken, and
        # released however the read ends: everything after the add runs inside the try
        if (cluster_id, key) in _reading:
            return None
        _reading.add((cluster_id, key))
    answered = False
    try:
        url = f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{node}/{vm_type}/{vmid}/config"
        resp = mgr._api_get(url, timeout=READ_TIMEOUT)
        answered = True
        if resp is not None and getattr(resp, 'status_code', 0) == 200:
            # MK Dec 2026 - a 200 without a config (data null) is no read of a guest with
            # no volumes: it goes as a failed one, and the list the entry had stays
            data = resp.json().get('data')
            if isinstance(data, dict):
                ingest(cluster_id, vm_type, vmid, data, status, node)
                return True
    except Exception as e:
        logging.debug(f"[guest-index] {cluster_id}/{vm_type}/{vmid}: {e}")
    finally:
        with _lock:
            _reading.discard((cluster_id, key))
    _mark_tried(cluster_id, key, asked)
    return answered


def _drain(queues, budget, deadline):
    """Read the configs of `queues` round robin, so one large cluster does not take
    every read: at most `budget`, and no new read once `deadline` seconds are over.
    An item of a queue is (key, node), or (key, node, the name the resource list shows for
    the guest). A queue is (cluster_id, manager, due list), or with a fourth element the
    state the resource list shows for each guest, {(vm_type, vmid): status}, which is kept
    with the entry. A guest another read is under way for is left to that read. Returns
    how many configs were read."""
    read, stop_at = 0, time.monotonic() + deadline
    while queues and read < budget and time.monotonic() < stop_at:
        for item in list(queues):
            cid, mgr, due = item[:3]
            states = item[3] if len(item) > 3 else {}
            if read >= budget or time.monotonic() >= stop_at:
                break
            key, node, aimed = (due.pop(0) + (None,))[:3]
            got = _read_config(mgr, cid, key, node, aimed, states.get(key) if states else None)
            if got is not None:
                read += 1
                if not got:
                    # a node that let one read run into the timeout gets no second one this pass
                    due[:] = [d for d in due if d[1] != node]
            if not due:
                queues.remove(item)
    return read


def due_disks(cluster_id, rows, fresh=DISKS_FRESH, listed_at=None):
    """[(key, node, name)] of the Proxmox guests in `rows` whose config an export that asks
    for the disks is to read: first those without a usable list (never asked about, a
    read that failed, read from a guest of another name, read before the guest last
    started or moved, or read while it was in another state), in the order of `rows`,
    then those with the oldest lists. The name is the one the resource list shows for
    the guest when its entry is not the listed guest's, else None. One asked about less
    than `fresh` seconds ago is left alone, whatever came of it: an entry that is not the
    listed guest's is due at once, until a read aimed at the listed guest fails. A guest
    of a node that is down is left out: PVE says 'unknown' for it. `listed_at` is the
    moment `rows` were taken (stands_for), now where not given: the export judges its
    rows against it here and again when it hands the lists out, so the reads in between,
    however long they take, do not turn a list found good here into one it holds back."""
    entries = snapshot(cluster_id)
    due, old = [], []
    now = time.monotonic()
    listed_at = now if listed_at is None else listed_at
    for r in rows:
        key, node = _row_key(r), r.get('node')
        if key is None or not node or r.get('status') == 'unknown':
            continue
        vm_type, vmid = key
        entry = entries.get(key)
        if entry is None:
            due.append((key, node, None))
            continue
        asked_now = now - entry.get('at', 0) < fresh
        if entry.get('disks') is None:
            # no volumes to hand out: a read that failed a moment ago is not repeated
            if not asked_now:
                due.append((key, node, None))
        elif not stands_for(entry, r, listed_at):
            # MK Dec 2026 (#1404) - read from a guest of another name, before this one
            # started (or moved), or in another state than it is in: due at once, unless a
            # read aimed at this very guest failed a moment ago; a guest whose config cannot
            # be read must not take the first read of every export from the others
            listed = listed_name(vm_type, vmid, r.get('name'))
            if not (asked_now and entry.get('asked') == listed):
                due.append((key, node, listed))
        elif not asked_now:
            old.append((entry.get('at', 0), key, node))
    old.sort(key=lambda o: o[0])
    return due + [(key, node, None) for _, key, node in old]


def states_of(rows):
    """{(vm_type, vmid): status} of the guest rows of a resource list: the state each
    guest is in when its config is read, which is kept with its entry."""
    out = {}
    for r in rows:
        key = _row_key(r)
        if key is not None:
            out[key] = r.get('status')
    return out


def top_up(queues, budget=DISKS_BUDGET, deadline=DISKS_DEADLINE):
    """Fill the index in for an export that asks for the disks: `queues` is
    [(cluster_id, mgr, due_disks(...))] of the guests in the export, or with the rows
    of the guest list as a fourth element, which say what state each guest is in.
    Bounded like a refresher pass, so a large estate is never asked one request per
    guest at once; the export counts the guests it still has no list for. Returns how
    many configs it read. Never raises: an export must not fail over the index."""
    try:
        drained = []
        for item in queues:
            cid, mgr, due = item[:3]
            if due:
                drained.append((cid, mgr, list(due), states_of(item[3])) if len(item) > 3
                                else (cid, mgr, list(due)))
        return _drain(drained, budget, deadline)
    except Exception as e:
        logging.debug(f"[guest-index] top up stopped: {e}")
        return 0


def refresh_pass(budget=PASS_BUDGET, deadline=PASS_DEADLINE):
    """One pass over every connected Proxmox cluster. Returns how many configs it read."""
    with _lock:
        for cid in [c for c in _index if c not in cluster_managers]:
            del _index[cid]
    queues = []
    now = time.monotonic()
    for cid, mgr in list(cluster_managers.items()):
        if getattr(mgr, 'cluster_type', 'proxmox') != 'proxmox' or not getattr(mgr, 'is_connected', False):
            continue
        try:
            listed = mgr.get_vm_resources(max_age=LIST_MAX_AGE) or []
            # the moment the list came, which may be a copy the manager kept
            listed_at = time.monotonic() - _list_age(mgr, listed)
            rows = [r for r in listed if isinstance(r, dict)]
            if rows:
                # an empty answer is as likely a failed read as a cluster without guests.
                # An entry whose guest goes by another name now was read from the guest
                # that had the id before: it goes too, so the new one is read first
                entries = snapshot(cid)
                keep = set()
                for r in rows:
                    key = _row_key(r)
                    if key is not None and same_guest(entries.get(key), r.get('name')):
                        keep.add(key)
                forget(cid, keep)
            # what a list holds is the cluster's word: whatever goes wrong with it costs
            # this cluster, the ones after it are still read
            due = _due(cid, rows, snapshot(cid), now, listed_at)
            states = states_of(rows)
        except Exception as e:
            logging.debug(f"[guest-index] guest list of {cid}: {e}")
            continue
        if due:
            queues.append((cid, mgr, due, states))
    # round robin, so one large cluster does not take every pass
    return _drain(queues, budget, deadline)


def _loop():
    time.sleep(PASS_SECONDS)
    while True:
        try:
            # where users are served: an active instance, or a standby the leader made one
            if ha.is_active() or ha.serve_assigned():
                refresh_pass()
        except Exception as e:
            logging.warning(f"[guest-index] pass failed: {e}")
        time.sleep(PASS_SECONDS)


def start_guest_index_thread():
    global _thread
    if _thread is None or not _thread.is_alive():
        _thread = threading.Thread(target=_loop, daemon=True, name='guest-index')
        _thread.start()
        logging.info(f"Guest search index started ({PASS_BUDGET} configs per {PASS_SECONDS}s)")
