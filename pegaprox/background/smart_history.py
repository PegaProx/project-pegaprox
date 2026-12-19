# -*- coding: utf-8 -*-
"""The SMART values of every physical disk as a history - stage 1 of #1132

MK Dec 2026 - the node page shows the SMART values of a disk as they are now, and nothing
said how they moved. A collector stores them and a read API hands them out (the route
disks/smart-history of api/datacenter.py). The alerts on them and the chart come in the
later stages of #1132.

Every INTERVAL_DEFAULT minutes (the server setting smart_history_interval, INTERVAL_MIN to
INTERVAL_MAX) a pass reads, on the active instance, every connected Proxmox VE cluster that
is not paused: one GET of /nodes for its nodes, then one GET of
/nodes/<n>/disks/list?skipsmart=1 per online node (at most NODES_MAX nodes of a cluster; the
next pass of the cluster starts where this one stopped, so a cluster of many nodes gets each
of them in turn), then one GET of /nodes/<n>/disks/smart per whole disk, in the order of the
list. FANOUT nodes are read at once and one disk after the other on each. A node is read
for at most DISK_MAX disks within NODE_BUDGET seconds, and the next pass of the node goes
on where this one stopped, so a node with slow disks gets each of them in turn. One SMART
read has REQUEST_MAX seconds; a disk whose answer takes longer is passed over, so it does
not keep the disks behind it from their turn. So a pass costs one SMART request per disk:
200 nodes with 8 disks each are 1600 requests, at most 8 at a time, where no cluster has
more than NODES_MAX of them; one cluster of 200 nodes reads 64 in a pass, and the passes
after it go on with the rest: four passes until each of its nodes was read once. Without
skipsmart the list itself would run smartctl on every disk of the node, one after the
other, outside these bounds, and one disk whose smartctl hangs would hold the list past the
timeout of the request and cost the node all its samples. A SMART read can wake a disk from
standby, which is why the collector is off (smart_history_enabled) until an admin switches
it on.

What a cluster answers is data. An answer is read up to ROSTER_MAX bytes (the nodes),
LIST_MAX bytes (the list) or SMART_MAX bytes (one disk) and is none past that; a number is
looked at up to TEXT_MAX characters; the name of a disk is at most KEY_MAX characters and
a device path PATH_MAX; a node read ends after LIST_WAIT + NODE_BUDGET + REQUEST_MAX
seconds and one SMART read after REQUEST_MAX, however slowly the answer comes: on gevent's
hub at the moment itself, elsewhere after the next piece of the answer, for the read looks
at the clock between two pieces.

One request gives one sample (parse_smart): the health text, the percent of life left, the
reallocated and the pending sectors, the media errors, the temperature and the hours run.
What a disk does not say stays NULL, never 0; an answer that says nothing is no sample. A
disk whose answer is empty or failed gets no sample in that pass, and neither does one that
answers only health UNKNOWN, which Proxmox VE says of a disk without SMART and of a read
that failed, or only SMART Disabled (_says_something). A disk goes by a name that survives
a restart (disk_key): its by-id link, else its serial, else its device path; two disks of a
node that would go by one name get no sample, the history would hold two.

The samples go into smart_history, a table of this host (core/ha.py LOCAL_TABLES) like the
metrics history: too many rows to hand to a standby, and only the active reads. Before a
pass stores its rows it prunes the table (core/db.py prune_smart_history): a sample older
than the retention (retention_days, RETENTION_DAYS by default) goes, one older than RAW_HOURS
stays only as the first of its disk in its hour. Where no pass runs, switched off or on a
standby, the loop prunes once every PRUNE_IDLE seconds all the same. At 200 nodes with 8
disks each and the default interval that is about 150,000 rows for the last day and 38,000
for each one before, 1.3 million rows for the 30 days of the default retention.

The loop wakes every TICK seconds and passes when the switch is on and the interval is
over, counted on the monotonic clock. It reads the settings on every look, so a change
applies without a restart, and keeps the switch in memory (_held) for the reads of a pass,
which a save through save() turns over at once. Nothing here writes to a cluster: the three
requests are GETs, which the transport guard and the federation's fence let through unasked
(core/ha_transport.py). All three go out without the manager's bookkeeping (_api_get): they
are no samples of the API latency of a cluster, they do not mark it connected or
disconnected, and none of them answers a 401 with a new login. A node is asked only of a
cluster that is connected when the pass looks; the two reads of a node keep the login every
read of the manager makes where it finds the cluster marked disconnected, which can happen
between the look of the pass and theirs. The node list a pass starts from is asked for by
the collector itself (get_node_roster), not taken from the manager's cached one, whose
refresh runs through that bookkeeping, and the ask ends after REQUEST_MAX seconds however
slowly the answer comes in: on gevent's hub at the moment itself, elsewhere after the next
piece of the answer. Before each disk the pass looks that it may read on: the
instance active, the switch still on, the cluster the same. The node lists and the reads of
the nodes run side by side under _fan_out, which waits for every wave of them, so a cluster
that hangs costs its own greenlet and not the hub.
"""

import bisect
import logging
import os
import re
import threading
import time

from pegaprox.globals import cluster_managers
from pegaprox.core import ha
from pegaprox.core.db import get_db
from pegaprox.utils.sanitization import not_one_path_segment

SWITCH = 'smart_history_enabled'
INTERVAL = 'smart_history_interval'
INTERVAL_DEFAULT = 15   # minutes between two passes (smart_history_interval)
INTERVAL_MIN = 5
INTERVAL_MAX = 120
RETENTION_DAYS = 30     # days a sample stays (PEGAPROX_SMART_HISTORY_RETENTION_DAYS, 7 to 365)
RAW_HOURS = 24          # hours a disk keeps every sample; after them one an hour
THIN_SLICE = 900        # seconds of samples one thinning statement looks at (one pass at the default)
RETENTION_SLICE = 3600  # seconds of samples one statement of the retention deletes
NODE_BUDGET = 45        # seconds of SMART reads per node and pass
DISK_MAX = 48           # disks read per node and pass
CLUSTER_DISKS_MAX = 512 # disks a cluster lends a pass over all its nodes: a node of a
                        # cluster of many nodes reads its share, the rest next pass
FANOUT = 8              # nodes read at once
TICK = 30               # seconds between two looks of the loop
PRUNE_IDLE = 3600       # seconds between two prunings while no pass runs (off, or a standby)
HEALTH_MAX = 40
TEXT_MAX = 40           # characters of a number that is looked at
KEY_MAX = 255           # characters of the name a disk goes by
PATH_MAX = 255          # characters of a device path
NODE_MAX = 63           # characters of a node name, a host name
NODES_MAX = 64          # online nodes a cluster lends a pass; the rest are the first of the next
ROSTER_MAX = 1 << 20    # bytes of one answer of /nodes
LIST_MAX = 1 << 20      # bytes of one answer of /disks/list
SMART_MAX = 1 << 18     # bytes of one answer of /disks/smart
REQUEST_MAX = 15        # seconds one request may take: the timeout of the manager, 10, and a margin
LIST_WAIT = REQUEST_MAX # seconds the list of a node may take before the budget starts

log = logging.getLogger(__name__)

# the clocks; the tests set them
_now = time.time
_mono = time.monotonic

_stop = threading.Event()
_thread = None
_last_pass = None      # when the loop last passed, on the monotonic clock
_last_prune = None     # when the table was last pruned, on the monotonic clock
_cursor = {}           # (cluster id, node) -> where the next pass of the node goes on
_node_turn = {}        # cluster id -> the node a pass read last there, by name: the next pass starts after it
# MK Dec 2026 (#1132) - the switch as the loop read it last or a save set it. The node reads
# of a pass look at this before every disk: reading the settings there cost a load of all of
# them, and a database connection of its own, in every node greenlet before each disk
_held = {'on': False}
try:
    from gevent.timeout import Timeout as _Timeout
except ImportError:    # without gevent there is no deadline but the socket timeouts
    _Timeout = None


# ---------------------------------------------------------------------------
# what one SMART request says
# ---------------------------------------------------------------------------

_INT64 = 2 ** 63
_FIRST_NUMBER = re.compile(r'\d+')
# 1234 printed as 1,234
_THOUSANDS = re.compile(r'(?<=\d),(?=\d)')
_INTEGER = re.compile(r'[+-]?\d+')
# the digits before the point once only: '\d+\.?\d*' could split a run of them two ways
_NUMBER = re.compile(r'[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$')
# the labels of smartctl's text for an NVMe or a SAS disk; the first is the line Proxmox VE
# reads the wear of an SSD from (PVE::Diskmanage::get_smart_data), ignoring the case: a SAS
# SSD has 'Percentage used endurance indicator'
_USED = re.compile(r'^[ \t]*Percentage Used(?: endurance indicator)?:[ \t]*(\d+(?:\.\d+)?)'
                   r'[ \t]*%', re.M | re.I)
_TEXT_VALUES = (
    ('media_errors', re.compile(r'^[ \t]*Media and Data Integrity Errors:[ \t]*([+-]?[\d,]+)', re.M)),
    # the line of an NVMe disk, and the one of a SAS disk
    ('temperature', re.compile(r'^[ \t]*(?:Temperature|Current Drive Temperature):[ \t]*([+-]?[\d,]+)', re.M)),
    # an NVMe disk, and a SAS one, whose -A output has 'hours:minutes 34521:12' (scsiprint.cpp)
    ('hours', re.compile(r'^[ \t]*(?:Power On Hours:|Accumulated power on time, hours:minutes)'
                         r'[ \t]*([+-]?[\d,]+)', re.M)),
)


def _text(value):
    """value stripped when it is text of at most TEXT_MAX characters, else None. Longer text
    is no number: Proxmox VE sends none that long, and a long run of digits costs a regular
    expression the square of its length, on the one thread everything runs on."""
    value = value.strip()
    return value if len(value) <= TEXT_MAX else None


_LONE_SURROGATE = re.compile('[\ud800-\udfff]')


def _wash(value):
    """The text with U+FFFD for a lone surrogate: JSON may carry one ('\\ud800'), and
    SQLite refuses the row it is in, which would cost the whole batch of a node."""
    try:
        return _LONE_SURROGATE.sub('\ufffd', value)
    except Exception:
        return ''


def _whole(value):
    """value as an int that SQLite keeps (64 bits), else None: a number, or text holding
    one; a float is cut at the point. A bool is no number."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if -_INT64 <= value < _INT64 else None
    if isinstance(value, float):
        if value != value or value in (float('inf'), float('-inf')):
            return None
        return _whole(int(value))
    if isinstance(value, str):
        value = _text(value)
        if value is None:
            return None
        text = _THOUSANDS.sub('', value)
        # MK Dec 2026 - whole text goes to int() itself: through float() 9007199254740993 came
        # back as ...992, and a count near the top of 64 bits as None, where the same number
        # as JSON is kept exact
        if _INTEGER.fullmatch(text):
            return _whole(int(text))
        if not _NUMBER.fullmatch(text):
            return None
        try:
            return _whole(int(float(text)))
        except (ValueError, OverflowError):
            return None
    return None


def _first(value):
    """An attribute's raw value as its first integer: '12', ' 12' and '12h' are 12."""
    if isinstance(value, str):
        value = _text(value)
        if value is None:
            return None
        found = _FIRST_NUMBER.search(_THOUSANDS.sub('', value))
        if found is None:
            return None
        try:
            return _whole(int(found.group()))
        except ValueError:
            return None
    return _whole(value)


def _raw_by_id(attributes):
    """{id: (name, raw value)} of the attributes of an ATA answer, the first line of an id."""
    found = {}
    if isinstance(attributes, (list, tuple)):
        for attribute in attributes:
            if not isinstance(attribute, dict):
                continue
            ident = _first(attribute.get('id'))
            if ident is not None and ident not in found:
                found[ident] = (attribute.get('name'), attribute.get('raw'))
    return found.get


def _attr(entry, name=None):
    """The raw value of an attribute as its first integer; with `name` only when the disk
    calls the attribute that. Attribute 9 counts hours, minutes or seconds by what the
    disk calls it, and 194 may be a tenfold: under another name the value is none of ours."""
    if entry is None:
        return None
    called, raw = entry
    return _first(raw) if name is None or called == name else None


def _life_left(value):
    """The percent of life left for a percent used, from 0 to 100 and cut at the point (97
    for 2.5 used); None for what is no finite number."""
    if value is None or isinstance(value, bool) or not isinstance(value, (int, float, str)):
        return None
    try:
        if isinstance(value, str):
            value = _text(value)
            if value is None:
                return None
            value = _THOUSANDS.sub('', value)
        left = 100 - float(value)
    except (ValueError, OverflowError):
        return None
    if left != left or left in (float('inf'), float('-inf')):
        return None
    if left <= 0:
        return 0
    left = _whole(left)
    return None if left is None else min(100, left)


# MK Dec 2026 (#1132) - the attributes Proxmox VE reads the wear of an ATA SSD from, in its
# order (PVE::Diskmanage::get_wear_leveling_info): the first that a name contains counts,
# with its normalized value. The list asks no SMART of a disk (skipsmart), so its wearout is
# N/A and the collector works it out from the SMART answer the way the list would have
_WEAR_ATTRIBUTES = (
    'Media_Wearout_Indicator', 'SSD_Life_Left', 'Wear_Leveling_Count', 'Perc_Write/Erase_Ct_BC',
    'Perc_Rated_Life_Remain', 'Remaining_Lifetime_Perc', 'Percent_Lifetime_Remain', 'Lifetime_Left',
    'PCT_Life_Remaining', 'Lifetime_Remaining', 'Percent_Life_Remaining', 'Percent_Lifetime_Used',
    'Perc_Rated_Life_Used',
)
# the disk types the list reads a wear for (is_ssdlike); for any other it stays N/A
_WEARS = ('ssd', 'nvme')


def _percent(value):
    """value as a whole percent of life left: below 0 is 0 (Proxmox VE writes 100 minus the
    percent used, which passes 100 on a worn disk), above 100 or no number is None."""
    value = _whole(value)
    if value is None or value > 100:
        return None
    return max(value, 0)


def _ata_wear(attributes):
    """The percent of life left of an ATA answer as the disk list works it out, else None."""
    if not isinstance(attributes, (list, tuple)):
        return None
    named = [a for a in attributes if isinstance(a, dict) and isinstance(a.get('name'), str)]
    for register in _WEAR_ATTRIBUTES:
        for attribute in named:
            if register in attribute['name']:
                found = _whole(attribute.get('value', attribute.get('normalized')))
                if found is not None:
                    return found
                break
    return None


def parse_smart(answer, disk_type=None):
    """{'health', 'wearout', 'reallocated', 'pending', 'media_errors', 'temperature', 'hours'}
    of what GET /nodes/<n>/disks/smart answered: every number an int or None, health a str of
    at most HEALTH_MAX characters or None. Never raises.

    health is the text Proxmox VE took from smartctl (PASSED, FAILED, OK, SMART Disabled), or
    UNKNOWN where it had none. wearout is the percent of life left from 0 to 100 as the disk
    list of Proxmox VE has it: the wearout of a text answer (100 minus the percent used of
    its 'Percentage Used' line), the first wear attribute of an ATA one (_WEAR_ATTRIBUTES),
    and only for a disk_type the list reads a wear for (ssd, nvme); disk_type None takes it
    whatever the type. An ATA answer (type 'ata') gives the raw values of the attributes 5
    (reallocated sectors) and 197 (pending sectors), and of 9 (hours) and 194 (temperature)
    where the disk calls them Power_On_Hours and Temperature_Celsius: under another name the
    raw value counts something else and stays None. What Proxmox VE sends for an NVMe or a
    SAS disk is type 'text' with the lines of smartctl (PVE::Diskmanage::get_smart_data);
    those are read for the media errors, the hours and the temperature, from the line
    Temperature: of an NVMe disk or Current Drive Temperature: of a SAS one. An answer of
    type 'nvme' with JSON fields, and a temperature beside the attributes of an ATA one, are
    read as well; Proxmox VE sends neither today. Anything else, or anything missing, is
    None."""
    out = {'health': None, 'wearout': None, 'reallocated': None, 'pending': None,
           'media_errors': None, 'temperature': None, 'hours': None}
    try:
        if not isinstance(answer, dict):
            return out
        health = answer.get('health')
        if isinstance(health, str) and health.strip():
            out['health'] = _wash(health.strip())[:HEALTH_MAX]
        kind = answer.get('type')
        if kind == 'ata':
            raw = _raw_by_id(answer.get('attributes'))
            out['wearout'] = _ata_wear(answer.get('attributes'))
            out['reallocated'] = _attr(raw(5))
            out['pending'] = _attr(raw(197))
            out['hours'] = _attr(raw(9), 'Power_On_Hours')
            out['temperature'] = _whole(answer.get('temperature'))
            if out['temperature'] is None:
                out['temperature'] = _attr(raw(194), 'Temperature_Celsius')
        elif kind == 'nvme':
            out['wearout'] = _life_left(answer.get('percentage_used'))
            out['media_errors'] = _whole(answer.get('media_errors'))
            out['temperature'] = _whole(answer.get('temperature'))
            out['hours'] = _whole(answer.get('power_on_hours'))
        elif kind == 'text':
            # the number Proxmox VE worked out itself, else the line it works it out from
            out['wearout'] = _percent(answer.get('wearout'))
            text = answer.get('text')
            if isinstance(text, str):
                if out['wearout'] is None:
                    found = _USED.search(text)
                    out['wearout'] = _life_left(found.group(1)) if found else None
                for name, pattern in _TEXT_VALUES:
                    found = pattern.search(text)
                    if found:
                        out[name] = _whole(found.group(1))
        # MK Dec 2026 (#1132) - the percent of life left is 0 to 100 or none: a disk says it
        # as it wants, and a number beside that is no percent
        if out['wearout'] is not None and not 0 <= out['wearout'] <= 100:
            out['wearout'] = None
        if disk_type is not None and disk_type not in _WEARS:
            out['wearout'] = None
    except Exception as e:
        log.debug(f"[smart-history] an answer Proxmox VE gave was not read: {e}")
    return out


# ---------------------------------------------------------------------------
# the name of a disk
# ---------------------------------------------------------------------------

def disk_key(entry):
    """The name a disk goes by in the history, the same after a restart: its by-id link
    when /disks/list gives one, else 'serial:' and its serial in lower case, else its
    device path. 'unknown' is the serial Proxmox VE writes for a disk without one; several
    disks of a node carry it, so it is none. '' for what is no disk, also for a name longer
    than KEY_MAX characters or a path longer than PATH_MAX: no disk of Proxmox VE has one."""
    if not isinstance(entry, dict):
        return ''
    by_id = entry.get('by_id_link')
    if isinstance(by_id, str):
        by_id = _wash(by_id.strip())
        if by_id:
            return by_id if len(by_id) <= KEY_MAX else ''
    serial = entry.get('serial')
    if isinstance(serial, str):
        serial = _wash(serial.strip().lower())
        if serial and serial != 'unknown':
            return 'serial:' + serial if len(serial) + 7 <= KEY_MAX else ''
    devpath = entry.get('devpath')
    if isinstance(devpath, str) and devpath.startswith('/dev/') and len(devpath) <= PATH_MAX:
        return _wash(devpath)
    return ''


# ---------------------------------------------------------------------------
# the switch and the interval
# ---------------------------------------------------------------------------

_ON = ('true', 'on', '1', 'yes')


def _on(value):
    """Whether a stored switch means on: a true, a 1, or the word a form leaves."""
    if value is True:
        return True
    if isinstance(value, str):
        return value.strip().lower() in _ON
    return isinstance(value, (int, float)) and value == 1


def clamp_interval(value, default=INTERVAL_DEFAULT):
    """value as whole minutes from INTERVAL_MIN to INTERVAL_MAX: below is INTERVAL_MIN, above
    INTERVAL_MAX, and what is no number is `default`. Never raises."""
    minutes = _whole(value)
    return default if minutes is None else max(INTERVAL_MIN, min(INTERVAL_MAX, minutes))


def _settings():
    """The stored server settings; {} when they cannot be read, which is off."""
    try:
        from pegaprox.api.helpers import load_server_settings
        return load_server_settings() or {}
    except Exception as e:
        log.debug(f"[smart-history] the server settings were not read: {e}")
        return {}


def switch(settings=None):
    """(on, minutes) of the given or the stored server settings, the minutes clamped. Read
    from the stored ones, the switch is held for the reads of a pass (_held)."""
    stored = settings is None
    if stored:
        settings = _settings()
    if not isinstance(settings, dict):
        settings = {}
    on = _on(settings.get(SWITCH))
    if stored:
        _held['on'] = on
    return on, clamp_interval(settings.get(INTERVAL))


def save(key, value):
    """Store the switch (True or False) or the interval (minutes, clamped from INTERVAL_MIN
    to INTERVAL_MAX) and return what was stored. Raises ValueError on a key or a value that
    is not one, and whatever the write raises. The bulk save of the server settings leaves
    both out (api/helpers.py), so a form that saves back what it read a while ago turns
    neither over again. The switch lands in _held at once: switched off, the reads of a pass
    under way stop before their next disk."""
    if key == SWITCH:
        if not isinstance(value, bool):
            raise ValueError(f'{SWITCH} is true or false')
    elif key == INTERVAL:
        value = clamp_interval(value, default=None)
        if value is None:
            raise ValueError(f'{INTERVAL} is a number of minutes')
    else:
        raise ValueError(f'{key!r} is no setting of the SMART history')
    get_db().save_server_setting(key, value)
    if key == SWITCH:
        _held['on'] = value
    return value


# ---------------------------------------------------------------------------
# one pass
# ---------------------------------------------------------------------------

_OPTICAL = re.compile(r'(sr|scd|cdrom)\d*$')
# MK Dec 2026 (#1132) - NVMe namespaces over a fabric: PVE::Diskmanage::get_disks asks no
# SMART of them (is_remote_transport), as a query over a fabric can stall while a path
# recovers, and the collector does not either
_FABRICS = ('nvme-fc', 'nvme-tcp', 'nvme-rdma')


def _whole_disk(entry):
    """The device path of a whole disk with bytes to read, else None: not a partition, not
    an optical drive, not an NVMe namespace over a fabric, not of size 0, not a path longer
    than PATH_MAX."""
    devpath = entry.get('devpath')
    if not isinstance(devpath, str) or not devpath.startswith('/dev/') or len(devpath) > PATH_MAX:
        return None
    # Proxmox VE writes 'part' for a partition; the parent says it too
    if entry.get('parent') or entry.get('type') in ('part', 'partition', 'cdrom'):
        return None
    if entry.get('transport') in _FABRICS:
        return None
    if _OPTICAL.search(devpath.rsplit('/', 1)[-1]):
        return None
    size = _whole(entry.get('size'))
    return _wash(devpath) if size is not None and size > 0 else None


def _hub():
    """The hub of this thread, made where none exists yet: in it the deadline of a node
    read runs. None where gevent is not there to have one."""
    try:
        from gevent import get_hub, getcurrent
        hub = get_hub()
    except Exception:
        return None
    return hub if hub is not None and getcurrent() is not hub else None


def _deadline(seconds):
    """A gevent Timeout of `seconds`, to start() before a read and close() after it: it
    raises after that time however slowly an answer comes in, for the socket timeout of a
    request bounds a silence only. None without a hub: there the socket timeouts hold
    alone."""
    return _Timeout(seconds) if _Timeout is not None and _hub() is not None else None


# gevent's Timeout is no Exception, so it passes every 'except Exception' of a request
_CUT = (_Timeout,) if _Timeout else ()


def _says_something(sample):
    """Whether an answer holds more than its shape: a disk that says nothing is no sample.

    UNKNOWN is the health Proxmox VE fills in where smartctl gave none, and since
    pve-storage 0d2df304 also where the read failed (API2/Disks.pm smart answers 200 with
    only that). Alone it says nothing of the disk: a RAID volume, a USB bridge or a virtual
    disk would get a row of nulls every pass. SMART Disabled, what get_smart_data writes
    where smartctl finds SMART switched off, is no better: the same row of nulls every pass
    until someone switches it on, and the next one that reads a value is the sample."""
    if any(sample[k] is not None for k in (
            'wearout', 'reallocated', 'pending', 'media_errors', 'temperature', 'hours')):
        return True
    health = sample['health']
    return bool(health) and health.upper() not in ('UNKNOWN', 'SMART DISABLED')


def _read_node(mgr, node, at, cursor=0, going=None, limit=DISK_MAX):
    """{'reads', 'rows', 'next', 'cut', 'twin', 'list', 'asked'} of one node: the SMART reads
    made, what they gave, where the next pass of the node goes on when disks are left for it
    (cut), how many disks go by one name (twin), whether the list was read (list) and whether
    it was asked for at all (asked).

    The disks are taken from the list at `cursor`, round to the first again: a node with
    more disks than one pass reads gets each of them in turn. At most `limit` (DISK_MAX)
    reads within NODE_BUDGET seconds after the list, each within REQUEST_MAX, and none after
    `going` says stop. A disk that answers nothing gives no row, nor one whose answer says
    nothing or does not end within REQUEST_MAX, nor one of two disks that would go by one
    name. None where `going` says stop before the list is asked for: the node was not read,
    like one the fan-out gave up before its turn. Never raises."""
    out = {'reads': 0, 'rows': [], 'next': cursor, 'cut': False, 'twin': 0, 'list': False, 'asked': False}
    # MK Dec 2026 (#1132) - the whole node read ends after its time, also while an answer
    # still comes in byte by byte
    timer = _deadline(LIST_WAIT + NODE_BUDGET + REQUEST_MAX)
    try:
        if timer is not None:
            timer.start()
        if not getattr(mgr, 'is_connected', False):
            return out
        # MK Dec 2026 - a node that waited for its place in the fan-out asks first as well:
        # switched off meanwhile, or its cluster removed, it sends no list either
        if going and not going():
            return None
        # MK Dec 2026 (#1132) - no login from here: the two reads below log in where they find
        # the cluster disconnected, as every read of the manager does, but is_connected is
        # looked at right before each of them, and before every disk, with nothing between
        # that look and the look of the read itself that could let another greenlet disconnect
        # the cluster
        # MK Dec 2026 (#1132) - skipsmart: without it the list runs smartctl on every disk of
        # the node before it answers, and one that hangs costs the node all its samples
        # MK Dec 2026 (#1132) - the list and every SMART answer end at their time also where no
        # hub is: the manager looks at the clock between two pieces of the answer
        out['asked'] = True
        listed = mgr.get_node_disks(node, max_bytes=LIST_MAX, quiet=True, skipsmart=True, max_seconds=LIST_WAIT)
        out['list'] = isinstance(listed, (list, tuple))
        disks, names = [], {}
        for entry in listed if out['list'] else ():
            if not isinstance(entry, dict):
                continue
            devpath = _whole_disk(entry)
            key = disk_key(entry) if devpath else ''
            if key:
                disks.append((devpath, key, entry))
                names[key] = names.get(key, 0) + 1
        began, seen = _mono(), 0
        if disks:
            start = cursor % len(disks)
            for devpath, key, entry in disks[start:] + disks[:start]:
                # MK Dec 2026 (#1132) - looked at before every disk: a long list must not turn
                # into an hour of SMART requests on one node
                if out['reads'] >= limit or _mono() - began >= NODE_BUDGET or (going and not going()):
                    out['cut'] = True
                    break
                # the cluster lost its session: the read would log in again, which is
                # not this loop's to start
                if not getattr(mgr, 'is_connected', False):
                    out['cut'] = True
                    break
                seen += 1
                if names[key] > 1:
                    out['twin'] += 1
                    out['next'] = (start + seen) % len(disks)
                    continue
                # MK Dec 2026 - every read has REQUEST_MAX of its own. A disk whose answer
                # trickles on past it is passed over and has its turn again when the order
                # comes round: cut only by the node's deadline it would be the first of every
                # next pass, and the disks behind it never read
                own = _deadline(REQUEST_MAX)
                try:
                    if own is not None:
                        own.start()
                    # MK Dec 2026 (#1132) - and where no hub is, the manager looks at the clock
                    # between two pieces of the answer
                    answer = mgr.get_node_disk_smart(node, devpath, max_bytes=SMART_MAX, quiet=True,
                                                     max_seconds=REQUEST_MAX)
                except _CUT as cut:
                    if cut is not own:
                        raise
                    answer = None
                finally:
                    if own is not None:
                        own.close()
                out['reads'] += 1
                # MK Dec 2026 (#1132) - moved on only for a disk that was read to the end: one
                # whose answer was still coming in when the time ran out is the first of the
                # next pass. A read its own REQUEST_MAX cut above counts as read to the end
                out['next'] = (start + seen) % len(disks)
                if not isinstance(answer, dict) or not answer:
                    continue
                sample = parse_smart(answer, entry.get('type'))
                if _says_something(sample):
                    out['rows'].append((key, devpath, at, sample['health'] or '', sample['wearout'],
                                        sample['reallocated'], sample['pending'], sample['media_errors'],
                                        sample['temperature'], sample['hours']))
    except _CUT:
        # the answer took too long: what was read is kept, the disk it was reading waits, and
        # the rest is for the next pass
        out['cut'] = True
    except Exception as e:
        log.debug(f"[smart-history] the disks of {node!r} were not read: {e}")
    finally:
        if timer is not None:
            timer.close()
    return out


def _is_proxmox(mgr):
    """Whether a manager is one of Proxmox VE. Without the attribute it is taken for one;
    None is none."""
    return mgr is not None and getattr(mgr, 'cluster_type', 'proxmox') == 'proxmox'


def _clusters():
    """{cluster id: manager} of the connected Proxmox VE clusters that are not paused, the
    clusters a pass asks for their nodes. Nothing is read here."""
    out = {}
    for cluster_id, mgr in list(cluster_managers.items()):
        # MK Dec 2026 (#1132) - an ESXi host or an XCP-ng pool has no /disks/list, a cluster
        # nobody can reach or one in maintenance is asked for nothing
        if not _is_proxmox(mgr):
            continue
        if not getattr(mgr, 'is_connected', False):
            continue
        if getattr(getattr(mgr, 'config', None), 'paused', False) is True:
            continue
        out[cluster_id] = mgr
    return out


def _one_line(error, cap=120):
    """The text of an error, as the warning of a pass says it: one line, and cut after `cap`
    signs. What a cluster answers ends in the text of an error, and a cluster that answers with
    pages, or with line breaks, writes no pages and no lines that look like other records into
    the log, and no sign that a terminal takes for a command. An error whose text raises when
    it is asked for is named by its kind, as one that says nothing is, cut as a text is, and
    a kind whose name cannot be had either is an error: never raises."""
    try:
        text = ' '.join(str(error).split())
    except Exception:        # an error whose text cannot be had
        text = ''
    text = ''.join(ch for ch in text if ch.isprintable())[:cap]
    if text:
        return text
    try:
        return type(error).__name__[:cap]
    except Exception:        # a kind whose name cannot be had either
        return 'an error'


def _roster(cluster_id, mgr, going=None):
    """({node: info} as the cluster answers GET /nodes, or None where it was not read; why it
    was not read, or None), read the way the collector reads (the manager's get_node_roster,
    without its bookkeeping). A list that was read and is empty is {}. Where `going` says the
    pass no longer waits for the ask or may no longer read, nothing is asked for. The ask
    ends after REQUEST_MAX seconds however slowly the answer comes in, as a node read does:
    the timeout of a socket bounds a silence only, and a cluster that sent a byte every few
    seconds kept its greenlet and its socket for good. The bound is the timer of the gevent
    hub; without it the ask ends after the piece of the answer that comes past its time, and
    while the connection is made and the head of the answer comes, the timeouts of the
    socket alone hold."""
    if going is not None and not going():
        return None, 'the pass no longer waits for it'
    timer = _deadline(REQUEST_MAX)
    try:
        if timer is not None:
            timer.start()
        roster = mgr.get_node_roster(max_bytes=ROSTER_MAX, quiet=True, max_seconds=REQUEST_MAX)
    except _CUT:
        return None, f'it took longer than {REQUEST_MAX} s'
    except Exception as e:
        return None, 'not read: ' + _one_line(e)
    finally:
        if timer is not None:
            timer.close()
    if not isinstance(roster, dict):
        return None, 'the cluster answered no list of nodes'
    return roster, None


def _hosts(roster):
    """{node: info} of the nodes of a roster that have a name: a string of at most NODE_MAX
    characters that stays one segment of the path it goes into. A node the list still names
    is not gone, online or not."""
    # MK Dec 2026 (#1132) - the name goes into /nodes/<name>/disks: a slash, a '?', a '..' of
    # a cluster that answers junk would ask for another path of its API
    return {node: info for node, info in (roster or {}).items()
            if isinstance(node, str) and 0 < len(node) <= NODE_MAX and isinstance(info, dict)
            and not not_one_path_segment(node) and node not in ('.', '..')}


def _online(roster):
    """The names of the online nodes of a roster, in the order of their names: the nodes a
    pass may read."""
    return sorted(node for node, info in _hosts(roster).items() if info.get('status') == 'online')


def _targets(rosters, managers):
    """([(cluster id, node), manager], nodes_cut) of the nodes a pass reads: the online nodes
    of the clusters whose node list was read, at most NODES_MAX of a cluster, from where the
    last pass of the cluster stopped, which is kept as the node it read last, by name: the
    list changes from pass to pass, a place in it moves with every node that comes or goes,
    and a node could be left out of every pass. That holds where the names stay: a list that
    brought new names under the turn faster than it goes round could keep a node waiting,
    which no Proxmox VE cluster does. A list that names no online node leaves the turn as it
    is. nodes_cut counts the ones that wait for the next pass. The turn itself moves in
    _move_turns, once the reads are done: ({cluster id: the nodes of its turn, or None where
    all its online nodes are read}) is the third of the answer."""
    targets, cut, moves = [], 0, {}
    for cluster_id, roster in rosters.items():
        mgr, online = managers.get(cluster_id), _online(roster)
        if mgr is None:
            continue
        if not online:
            continue        # nothing to read: the turn stays, as it does for a cluster that is away
        # MK Dec 2026 (#1132) - a cluster says what it wants: no pass sends a thousand
        # requests because a list of nodes was long. The first node after the one read last,
        # by name, round to the first again, is where this pass starts
        last = _node_turn.get(cluster_id)
        start = bisect.bisect_right(online, last) % len(online) if last is not None else 0
        cut += max(len(online) - NODES_MAX, 0)
        turn = (online[start:] + online[:start])[:NODES_MAX]
        targets.extend(((cluster_id, node), mgr) for node in turn)
        moves[cluster_id] = turn if len(online) > NODES_MAX else None
    return targets, cut, moves


def _move_turns(moves, results):
    """The turn of a cluster goes on past the nodes of this pass whose list was asked for, in
    their order, and stops at the first that was not: a pass the switch, the standby or the
    deadline stopped before the lists leaves those nodes the first of the next one. MK Dec
    2026 (#1132) - the turn was kept before a node was read, and a pass that read none moved
    a cluster of many nodes past 64 of them all the same."""
    for cluster_id, turn in moves.items():
        if turn is None:
            _node_turn.pop(cluster_id, None)
            continue
        asked = 0
        for node in turn:
            got = results.get((cluster_id, node))
            if not (isinstance(got, dict) and got.get('asked')):
                break
            asked += 1
        if asked:
            _node_turn[cluster_id] = turn[asked - 1]


def _pass_deadline(nodes):
    """Seconds the fan-out over `nodes` may take: every node gets its list, its budget and
    one read, in its round of FANOUT nodes, and one request more: a read that ends at the
    deadline itself is still taken. It bounds the wave that asks the clusters for their nodes
    as well, which need one request each."""
    return -(-nodes // FANOUT) * (LIST_WAIT + NODE_BUDGET + REQUEST_MAX) + REQUEST_MAX


def _fan_out(calls, deadline):
    """({key: what its read gave}, how many reads were given up) of the node reads of a pass:
    every callable starts at once and FANOUT of them read at a time, each called with its
    key and a callable that says whether the pass still waits for it; the pass waits until
    all of them ended or `deadline` seconds passed. A read still under way then is given
    up: it counts for nothing and reads no disk more. The wait is an event that the reads
    set when the last of them ended, not joinall with a timeout, which came back before
    its time when waves of reads ended in one instant. Without gevent the reads run one
    after the other. Never raises."""
    if not calls:
        return {}, 0
    try:
        from gevent import spawn
        from gevent.event import Event
        from gevent.lock import Semaphore
    except Exception:
        return {key: fn(key, lambda: True) for key, fn in calls.items()}, 0
    end, results, left = _mono() + deadline, {}, [len(calls)]
    done, gate, on = Event(), Semaphore(FANOUT), [True]

    def slot(key, fn):
        with gate:
            return fn(key, lambda: on[0]) if on[0] else None

    def ended(greenlet):
        left[0] -= 1
        if left[0] <= 0:
            done.set()
    jobs = {key: spawn(slot, key, fn) for key, fn in calls.items()}
    for greenlet in jobs.values():
        greenlet.rawlink(ended)
    while left[0] > 0 and _mono() < end:
        done.wait(timeout=max(end - _mono(), 0))
    on[0] = False
    for key, greenlet in jobs.items():
        if greenlet.dead:
            try:
                if greenlet.successful():
                    results[key] = greenlet.value
            except Exception:
                pass
    return results, max(left[0], 0)


def collect_pass(now=None, settings=None):
    """One pass over every disk. {'clusters', 'nodes', 'disks', 'rows', 'seconds', 'skipped',
    'nodes_cut', 'no_list', 'no_roster', 'cut', 'silent', 'twins', 'given_up'}: the clusters
    and the nodes asked, the SMART reads made, the samples stored, how long it took, and why
    nothing was read ('disabled', 'standby'), else None; then the nodes of a cluster beyond
    NODES_MAX, which wait for the next pass, the nodes whose list was not read, the clusters
    whose node list was not read, the nodes with disks left for the next pass, the reads that
    gave no sample, the disks left out because two go by one name, and the nodes whose read
    was still under way when the pass ran out of time.

    Reads the settings itself when none are handed over. Prunes the table first, asks every
    cluster for its nodes under the fan-out, then reads FANOUT nodes at a time within one
    deadline (_fan_out), and stores what they gave once
    every node answered and the instance is still the active one. Before a cluster is asked
    for its nodes, before a node for its list, and before every disk the pass looks whether
    it still may read: the instance active, the switch still on (it exists because a read
    can wake a disk), the cluster still the one the pass started with, and the pass still
    waiting for what it asks."""
    global _last_prune
    began = _mono()
    summary = {'clusters': 0, 'nodes': 0, 'disks': 0, 'rows': 0, 'seconds': 0.0, 'skipped': None,
               'nodes_cut': 0, 'no_list': 0, 'no_roster': 0, 'cut': 0, 'silent': 0, 'twins': 0,
               'given_up': 0}
    if not switch(settings)[0]:
        summary['skipped'] = 'disabled'
        return summary
    if not ha.is_active():
        summary['skipped'] = 'standby'
        return summary
    at = int(_now() if now is None else now)
    # MK Dec 2026 (#1132) - before the pass stores anything: the rows to thin are the ones
    # stored since the pass before, and prune_smart_history takes them from the newest row
    _last_prune = _mono()
    get_db().prune_smart_history(at)
    managers = _clusters()
    # the switch as the pass holds it, which save() turns over: no settings read per disk
    still_on = (lambda: _on(settings.get(SWITCH))) if isinstance(settings, dict) else (lambda: _held['on'])

    def asked(cluster_id, mgr):
        # MK Dec 2026 (#1132) - an ask that gets its place in the fan-out after the switch went
        # off or the instance stood by is not sent; nor is it for a cluster that was removed or
        # added anew while the ask waited for its place. An ask gets its place only while the
        # pass still waits for it, the fan-out looks before it hands the place: the callable
        # that says whether it does is not looked at here again
        def ask(_key, _live):
            if cluster_managers.get(cluster_id) is not mgr:
                return None, 'the cluster changed on the way'
            return _roster(cluster_id, mgr, lambda: ha.is_active() and still_on())
        return ask
    # MK Dec 2026 (#1132) - the node list of every cluster is asked for under the fan-out as
    # well: a cluster that hangs costs its own greenlet and not the hub every request runs on.
    # None of the asks is given up at the end of the wave, each ends at its own REQUEST_MAX
    # seconds, long before. A cluster whose list was not read is left out here and keeps the
    # place of its nodes; a list that was read and is empty is a cluster without online nodes
    lists, _unreached = _fan_out({('roster', cluster_id): asked(cluster_id, mgr)
                                  for cluster_id, mgr in managers.items()}, _pass_deadline(len(managers)))
    got = {key[1]: value for key, value in lists.items()}       # {cluster id: (roster, why)}
    rosters = {cluster_id: roster for cluster_id, (roster, _why) in got.items() if roster is not None}
    # MK Dec 2026 (#1132) - a cluster that is gone, or another one now under its id, is no
    # cluster of this pass any more: neither counted nor complained of
    unread = {cluster_id: got.get(cluster_id, (None, 'not read in time'))[1]
              for cluster_id in managers
              if cluster_id not in rosters and cluster_managers.get(cluster_id) is managers[cluster_id]}
    summary['no_roster'] = len(unread)
    if unread and ha.is_active() and still_on():
        # MK Dec 2026 (#1132) - a cluster whose nodes were not read is no cluster without nodes:
        # said where the log shows it, with why, for the reads of the cluster stop with it
        log.warning("[smart-history] the nodes of "
                    + ', '.join(f"{cluster_id} ({why})" for cluster_id, why in sorted(unread.items(), key=str))
                    + " were not read: no disk of these clusters is read in this pass")
    targets, summary['nodes_cut'], moves = _targets(rosters, managers)
    # how many disks a node may read this pass: a cluster lends CLUSTER_DISKS_MAX over all
    # its nodes, so one of a cluster of many nodes reads its share and the rest next pass
    nodes_of = {}
    for (cluster_id, _node), _mgr in targets:
        nodes_of[cluster_id] = nodes_of.get(cluster_id, 0) + 1
    calls, managers_of = {}, {}
    for (cluster_id, node), mgr in targets:
        managers_of[(cluster_id, node)] = mgr
        start = _cursor.get((cluster_id, node), 0)
        limit = max(1, min(DISK_MAX, CLUSTER_DISKS_MAX // nodes_of[cluster_id]))
        # MK Dec 2026 (#1132) - looked at before every disk: an admin who switches the collector
        # off must not see reads go on to the end of a pass that may take half an hour, and a
        # cluster removed on the way is not read on with a ticket that died with it
        going = (lambda c=cluster_id, m=mgr: ha.is_active() and still_on() and cluster_managers.get(c) is m)
        calls[(cluster_id, node)] = (lambda target, live, _mgr=mgr, _start=start, _limit=limit, _going=going:
                                    _read_node(_mgr, target[1], at, _start,
                                               lambda: bool(live) and live() and _going(), _limit))
    results, summary['given_up'] = _fan_out(calls, _pass_deadline(len(calls)))
    _move_turns(moves, results)
    db, reads, kept, gone = get_db(), 0, ha.is_active(), 0
    for (cluster_id, node), got in results.items():
        if not got:
            continue
        reads += got['reads']
        summary['silent'] += got['reads'] - len(got['rows'])
        summary['twins'] += got['twin']
        summary['no_list'] += 0 if got['list'] else 1
        # MK Dec 2026 (#1132) - removed or added anew on the way: its ticket died with it, so
        # what it gave is not stored under the id, and the next pass starts at its top
        if cluster_managers.get(cluster_id) is not managers_of.get((cluster_id, node)):
            gone += 1
            _cursor.pop((cluster_id, node), None)
            continue
        if got['cut']:
            summary['cut'] += 1
            _cursor[(cluster_id, node)] = got['next']
        elif not got['list']:
            # MK Dec 2026 (#1132) - the list was not read, so nothing was read: the node keeps
            # the place of the pass before. A cursor dropped here read the first disks again
            # with every pass that got its list, and never the rest of a long node
            pass
        else:
            _cursor.pop((cluster_id, node), None)
        if not got['rows'] or not kept:
            continue
        try:
            stored = db.add_smart_samples(cluster_id, node, got['rows'])
        except Exception as e:
            log.warning(f"[smart-history] the samples of {cluster_id}/{node!r} were not stored: {e}")
            continue
        if stored < len(got['rows']):
            # MK Dec 2026 (#1132) - the cluster went after the last look of the pass, while its
            # nodes were still being read: what they gave lands nowhere, nor under an id a
            # cluster added later would inherit
            log.warning(f"[smart-history] {len(got['rows']) - stored} sample(s) of {cluster_id}/{node!r} "
                        "were not stored: its cluster is gone")
        summary['rows'] += stored
    # the cursors of nodes that are gone go with them: of a cluster that left, or one whose
    # node list no longer names them. A cluster whose list was not read this pass keeps them,
    # and so does a node that is offline: the list still names it, and it goes on where it
    # stopped when it is back. MK Dec 2026 (#1132) - so does a cluster that is disconnected or
    # paused for a pass, as it keeps its turn: it is no cluster of this pass, and not gone
    named = {(cluster_id, node) for cluster_id, roster in rosters.items() for node in _hosts(roster)}
    for key in [k for k in _cursor if not _is_proxmox(cluster_managers.get(k[0]))
                or (k[0] in rosters and k not in named)]:
        del _cursor[key]
    # the turn of a cluster that is gone goes with it. One that is only disconnected or
    # paused keeps it: back, it goes on where it stopped and not with the first NODES_MAX
    # nodes again, which a cluster that drops out now and then never got past
    for cluster_id in [k for k in _node_turn if not _is_proxmox(cluster_managers.get(k))]:
        del _node_turn[cluster_id]
    if reads and not kept:
        log.warning(f"[smart-history] {reads} disk(s) were read after the instance stood by: not stored")
    if gone:
        log.warning(f"[smart-history] the cluster of {gone} node(s) changed on the way: their samples were not stored")
    summary.update(clusters=len({key[0] for key, _mgr in targets}), nodes=len(targets),
                   disks=reads, seconds=round(_mono() - began, 2))
    log.info(f"[smart-history] {summary['clusters']} cluster(s), {summary['nodes']} node(s), "
             f"{summary['disks']} disk(s) read, {summary['rows']} sample(s) stored, "
             f"{summary['seconds']} s"
             + (f", {summary['nodes_cut']} node(s) wait for the next pass" if summary['nodes_cut'] else '')
             + (f", {summary['no_list']} node(s) without a list" if summary['no_list'] else '')
             + (f", {summary['no_roster']} cluster(s) whose node list was not read" if summary['no_roster'] else '')
             + (f", {summary['cut']} node(s) with disks left for the next pass" if summary['cut'] else '')
             + (f", {summary['twins']} disk(s) left out that go by one name" if summary['twins'] else '')
             + (f", {summary['given_up']} node(s) given up before their read ended" if summary['given_up'] else ''))
    return summary


# ---------------------------------------------------------------------------
# the loop
# ---------------------------------------------------------------------------

def retention_days():
    """Days a sample stays: PEGAPROX_SMART_HISTORY_RETENTION_DAYS from 7 to 365, as the
    metrics history takes its own; RETENTION_DAYS where it is not set or no whole number."""
    try:
        days = int(os.environ.get('PEGAPROX_SMART_HISTORY_RETENTION_DAYS', '').strip())
    except ValueError:
        return RETENTION_DAYS
    return max(7, min(days, 365))


def _prune_idle():
    """The retention and the thinning while no pass prunes: the collector switched off, or
    this instance a standby, which keeps the table it filled as the active. At most once
    every PRUNE_IDLE seconds; an empty table costs two lookups over the index of the time."""
    global _last_prune
    now = _mono()
    if _last_prune is not None and now - _last_prune < PRUNE_IDLE:
        return
    _last_prune = now
    try:
        get_db().prune_smart_history(int(_now()))
    except Exception as e:
        log.warning(f"[smart-history] the old samples were not pruned: {e}")


def tick(settings=None):
    """One look of the loop: the summary of a pass, or None when none was due. A pass is
    due when the switch is on and INTERVAL minutes passed since the last one ended, on the
    monotonic clock; the interval is read again on every look. A pass that was skipped (a
    standby) is no pass. Where no pass runs the table is pruned all the same (_prune_idle):
    switched off, the samples would otherwise stay for good."""
    global _last_pass
    on, minutes = switch(settings)
    if not on:
        _prune_idle()
        return None
    now = _mono()
    if _last_pass is not None and now - _last_pass < minutes * 60:
        return None
    summary = collect_pass(settings=settings)
    if summary.get('skipped') is None:
        _last_pass = _mono()
    else:
        _prune_idle()
    return summary


def _loop():
    while not _stop.is_set():
        try:
            tick()
        except Exception as e:
            log.error(f"[smart-history] the pass failed: {e}")
        _stop.wait(TICK)


def start_smart_history_thread():
    global _thread
    if _thread is None or not _thread.is_alive():
        _stop.clear()
        _thread = threading.Thread(target=_loop, daemon=True, name='smart-history')
        _thread.start()
        logging.info("SMART history thread started")


def stop_smart_history_thread():
    _stop.set()
