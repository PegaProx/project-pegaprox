"""The SMART history of every physical disk, stage 1 of #1132 (background/smart_history.py).

A background collector reads, every INTERVAL minutes on the active instance and only while
an admin has switched it on, the SMART values of every whole disk of every online node of
every connected Proxmox VE cluster: one GET of /nodes/<n>/disks/list per node and one GET of
/nodes/<n>/disks/smart per disk. What it read goes into the table smart_history as one sample
per disk and pass. A disk whose answer is empty or failed gets no sample; a node is read for
at most NODE_BUDGET seconds or DISK_MAX disks; an ESXi host, an XCP-ng pool, a paused, a
disconnected and an offline cluster or node is not asked, and a standby reads nothing.

  * parse_smart: an ATA answer (attributes 5, 197, 9, 194), an NVMe answer, the text block of
    an NVMe or SAS disk as Proxmox VE hands it out, missing keys, and junk of every kind
  * disk_key: by-id link, serial, device path
  * collect_pass: what is read, what is stored, the budget, the summary
  * the loop: a pass only once the interval is over, the interval read again on every look,
    an exception ends nothing, the stop flag ends the loop

The clusters are faked at the two methods the collector calls; the clocks are faked.
MK Dec 2026
"""
import inspect
import logging
import os
import subprocess
import sys
import threading
import time
import types

import pytest

from pegaprox.core import ha

try:
    from pegaprox.background import smart_history
except ImportError:
    # a tree without the collector: every test then fails at what it checks
    smart_history = None


def _mod():
    assert smart_history is not None, 'pegaprox/background/smart_history.py is missing'
    return smart_history


def _fn(name):
    fn = getattr(_mod(), name, None)
    assert fn, f'smart_history.{name} is missing'
    return fn


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
T0 = 1_800_000_000        # an exact hour

# what PVE::Diskmanage::get_smart_data makes of smartctl for an ATA disk: id is three
# characters wide, raw is the text of the RAW_VALUE column
ATA = {
    'health': 'PASSED', 'type': 'ata',
    'attributes': [
        {'name': 'Raw_Read_Error_Rate', 'flags': 'POSR--', 'value': 100, 'normalized': 100, 'worst': 100,
         'threshold': 16, 'fail': '-', 'raw': '0', 'id': '  1'},
        {'name': 'Reallocated_Sector_Ct', 'flags': 'POSK--', 'value': 100, 'normalized': 100, 'worst': 100,
         'threshold': 10, 'fail': '-', 'raw': ' 37', 'id': '  5'},
        {'name': 'Power_On_Hours', 'flags': '-O--CK', 'value': 98, 'normalized': 98, 'worst': 98,
         'threshold': 0, 'fail': '-', 'raw': '12h', 'id': '  9'},
        {'name': 'Current_Pending_Sector', 'flags': 'PO--CK', 'value': 100, 'normalized': 100, 'worst': 100,
         'threshold': 0, 'fail': '-', 'raw': '0', 'id': '197'},
        {'name': 'Temperature_Celsius', 'flags': '-O---K', 'value': 68, 'normalized': 68, 'worst': 60,
         'threshold': 0, 'fail': '-', 'raw': '31 (0 25 40 0 0)', 'id': '194'},
    ],
}
# an NVMe disk: Proxmox VE sets type 'text' and keeps smartctl's block, and works out
# wearout (the percent of life left) from the "Percentage Used" line itself
NVME_TEXT = {
    'health': 'PASSED', 'type': 'text', 'wearout': 98, 'text': (
        '=== START OF SMART DATA SECTION ===\n'
        'SMART overall-health self-assessment test result: PASSED\n'
        '\n'
        'SMART/Health Information (NVMe Log 0x02, NSID 0x1)\n'
        'Critical Warning:                   0x00\n'
        'Temperature:                        40 Celsius\n'
        'Available Spare:                    100%\n'
        'Percentage Used:                    2%\n'
        'Data Units Written:                 24,431,647 [12.52 TB]\n'
        'Power On Hours:                     1,234\n'
        'Media and Data Integrity Errors:    0\n'
        'Temperature Sensor 1:               44 C\n'
    ),
}
# an answer that names the type and carries the values as keys
NVME_KEYS = {'health': 'PASSED', 'type': 'nvme', 'percentage_used': 2, 'media_errors': 0,
             'temperature': 40, 'power_on_hours': 1234}
# a SAS disk: what smartctl -H -A prints after the section header (scsiprint.cpp), as
# get_smart_data keeps it; the health line went into health
SAS_TEXT = {
    'health': 'OK', 'type': 'text', 'text': (
        '\n'
        'Current Drive Temperature:     37 C\n'
        'Drive Trip Temperature:        68 C\n'
        '\n'
        'Accumulated power on time, hours:minutes 34521:12\n'
        'Manufactured in week 32 of year 2017\n'
        'Specified cycle count over device lifetime:  50000\n'
        'Accumulated start-stop cycles:  95\n'
        'Specified load-unload count over device lifetime:  600000\n'
        'Accumulated load-unload cycles:  1490\n'
        'Elements in grown defect list: 0\n'
    ),
}
# a SAS SSD: the endurance line in the lower case smartctl writes it in, and the wearout
# Proxmox VE works out from it
SAS_SSD_TEXT = {
    'health': 'OK', 'type': 'text', 'wearout': 99, 'text': (
        '\n'
        'Percentage used endurance indicator: 1%\n'
        'Current Drive Temperature:     29 C\n'
        'Drive Trip Temperature:        70 C\n'
        '\n'
        'Accumulated power on time, hours:minutes 20733:33\n'
        'Manufactured in week 47 of year 2018\n'
        'Accumulated start-stop cycles:  130\n'
        'Elements in grown defect list: 0\n'
    ),
}
SAMPLE_KEYS = {'health', 'wearout', 'reallocated', 'pending', 'media_errors', 'temperature', 'hours'}
EMPTY = {'clusters': 0, 'nodes': 0, 'disks': 0, 'rows': 0, 'seconds': 0.0,
         'nodes_cut': 0, 'no_list': 0, 'cut': 0, 'silent': 0, 'twins': 0, 'given_up': 0}


# --- parse_smart -------------------------------------------------------------------------

def _parse():
    return _fn('parse_smart')


def test_an_ata_answer_gives_the_raw_values_of_attributes_5_197_9_and_194():
    parse = _parse()
    assert parse(ATA) == {'health': 'PASSED', 'wearout': None, 'reallocated': 37, 'pending': 0,
                          'media_errors': None, 'temperature': 31, 'hours': 12}
    assert parse(ATA, 'hdd') == parse(ATA, 'ssd') == parse(ATA)


def _worn(*named):
    """An ATA answer with wear attributes: (name, normalized value) in the order given."""
    return dict(ATA, attributes=ATA['attributes'] + [
        {'name': name, 'flags': 'PO--CK', 'value': value, 'normalized': value, 'worst': value,
         'threshold': 0, 'fail': '-', 'raw': '1234', 'id': str(170 + n)} for n, (name, value) in enumerate(named)])


def test_the_wear_of_an_ata_ssd_is_the_one_the_disk_list_works_out():
    """The list is read with skipsmart, so its wearout is N/A: the wear comes from the SMART
    answer as PVE::Diskmanage::get_wear_leveling_info takes it, the first attribute of its
    list a name contains, with the normalized value, and only for an ssd or nvme disk."""
    parse = _parse()
    assert parse(_worn(('Wear_Leveling_Count', 93)), 'ssd')['wearout'] == 93
    # the order of the list counts, not the order of the attributes
    assert parse(_worn(('Wear_Leveling_Count', 93), ('Media_Wearout_Indicator', 88)), 'ssd')['wearout'] == 88
    # a name that contains one of the list
    assert parse(_worn(('Perc_Write/Erase_Ct_BC', 71)), 'ssd')['wearout'] == 71
    assert parse(_worn(('Percent_Lifetime_Remain', 64)), 'nvme')['wearout'] == 64
    # the value, as Proxmox VE takes it, never the raw one
    assert parse(_worn(('SSD_Life_Left', 99)))['wearout'] == 99
    # a disk the list reads no wear for has none, whatever its attributes say
    for kind in ('hdd', 'usb', 'unknown', ''):
        assert parse(_worn(('Wear_Leveling_Count', 93)), kind)['wearout'] is None, kind
    # no wear attribute is no wear
    assert parse(ATA, 'ssd')['wearout'] is None
    assert parse(_worn(('Wear_Leveling', 93)), 'ssd')['wearout'] is None


def test_an_ata_raw_value_is_its_first_integer():
    parse = _parse()

    names = {'9': 'Power_On_Hours', '194': 'Temperature_Celsius'}

    def answer(**raws):
        return {'type': 'ata', 'attributes': [{'id': str(i).rjust(3), 'name': names.get(i, 'X'), 'raw': raw}
                                              for i, raw in raws.items()]}

    got = parse(answer(**{'5': '12', '197': ' 12', '9': '12h', '194': '12 (Min/Max 8/40)'}))
    assert (got['reallocated'], got['pending'], got['hours'], got['temperature']) == (12, 12, 12, 12)
    got = parse(answer(**{'5': 12, '197': 'Wh', '9': '', '194': None}))
    assert (got['reallocated'], got['pending'], got['hours'], got['temperature']) == (12, None, None, None)
    # a second line of an attribute is no second value, the first one counts
    twice = {'type': 'ata', 'attributes': [{'id': '  5', 'raw': '3'}, {'id': '  5', 'raw': '9'}]}
    assert parse(twice)['reallocated'] == 3
    # an attribute 194 of nothing, and a temperature of the answer itself
    assert parse({'type': 'ata', 'temperature': 44, 'attributes': [{'id': '194', 'name': 'Temperature_Celsius', 'raw': '41'}]})['temperature'] == 44
    assert parse({'type': 'ata', 'temperature': 'x', 'attributes': [{'id': '194', 'name': 'Temperature_Celsius', 'raw': '41'}]})['temperature'] == 41


def test_an_nvme_answer_gives_life_left_errors_temperature_and_hours():
    parse = _parse()
    assert parse(NVME_KEYS) == {'health': 'PASSED', 'wearout': 98, 'reallocated': None, 'pending': None,
                                'media_errors': 0, 'temperature': 40, 'hours': 1234}
    assert parse(dict(NVME_KEYS, percentage_used=100))['wearout'] == 0
    assert parse(dict(NVME_KEYS, percentage_used=2.5))['wearout'] == 97
    assert parse(dict(NVME_KEYS, percentage_used='2'))['wearout'] == 98
    assert parse({k: v for k, v in NVME_KEYS.items() if k != 'percentage_used'})['wearout'] is None
    assert parse(dict(NVME_KEYS, power_on_hours='1,234'))['hours'] == 1234


def test_the_text_block_of_an_nvme_disk_is_read_as_proxmox_ve_hands_it_out():
    """PVE::Diskmanage::get_smart_data sets type 'text' for an NVMe disk and keeps the lines
    of smartctl; of its own it sets only wearout, 100 minus the percent used."""
    parse = _parse()
    assert parse(NVME_TEXT) == {'health': 'PASSED', 'wearout': 98, 'reallocated': None, 'pending': None,
                                'media_errors': 0, 'temperature': 40, 'hours': 1234}
    assert parse(NVME_TEXT, 'nvme') == parse(NVME_TEXT)
    # the wearout Proxmox VE worked out counts; without it the line it works it out from
    assert parse(dict(NVME_TEXT, wearout=96))['wearout'] == 96
    assert parse(dict(NVME_TEXT, wearout=97.5))['wearout'] == 97
    without = {k: v for k, v in NVME_TEXT.items() if k != 'wearout'}
    assert parse(without)['wearout'] == 98
    assert parse(without, 'nvme')['wearout'] == 98
    assert parse(without, 'hdd')['wearout'] is None
    # the sensors of the drive are not its temperature, and a line in the middle of another
    # one is no label
    sensors = dict(without, text='Temperature Sensor 1:               60 C\nUsed: 3%\n'
                                'Percentage Used:                    3%\n')
    assert (parse(sensors)['temperature'], parse(sensors)['wearout']) == (None, 97)


def test_the_text_block_of_a_sas_disk_gives_health_temperature_hours_and_wear():
    parse = _parse()
    assert parse(SAS_TEXT) == {'health': 'OK', 'wearout': None, 'reallocated': None, 'pending': None,
                               'media_errors': None, 'temperature': 37, 'hours': 34521}
    assert parse(SAS_TEXT, 'hdd') == parse(SAS_TEXT)
    assert parse(SAS_SSD_TEXT, 'ssd') == {'health': 'OK', 'wearout': 99, 'reallocated': None, 'pending': None,
                                          'media_errors': None, 'temperature': 29, 'hours': 20733}
    # the endurance line itself, where the answer carries no wearout: in the lower case of
    # smartctl, matched ignoring the case as Proxmox VE does
    without = {k: v for k, v in SAS_SSD_TEXT.items() if k != 'wearout'}
    assert parse(without, 'ssd')['wearout'] == 99
    assert parse(dict(without, text='Percentage used endurance indicator: 2.5%\n'), 'ssd')['wearout'] == 97
    # the line of smartctl -l background, with the minutes after it
    background = dict(SAS_TEXT, text='    Accumulated power on time, hours:minutes 41556:49 [2493409 minutes]\n')
    assert parse(background)['hours'] == 41556


def test_health_is_what_proxmox_ve_wrote_cut_to_forty_characters():
    parse = _parse()
    for said in ('PASSED', 'FAILED!', 'OK', 'SMART Disabled', 'UNKNOWN'):
        assert parse({'health': said})['health'] == said
    assert parse({'health': 'x' * 300})['health'] == 'x' * 40
    assert parse({'health': ' PASSED '})['health'] == 'PASSED'
    assert parse({'health': ''})['health'] is None
    assert parse({'health': 5})['health'] is None
    assert parse({'health': ['PASSED']})['health'] is None


def test_what_is_missing_stays_none():
    parse = _parse()
    empty = {'health': None, 'wearout': None, 'reallocated': None, 'pending': None,
             'media_errors': None, 'temperature': None, 'hours': None}
    assert parse({}) == empty
    assert parse({'type': 'ata'}) == empty
    assert parse({'type': 'ata', 'attributes': []}) == empty
    assert parse({'type': 'ata', 'attributes': [{'id': '  5'}]}) == empty
    assert parse({'type': 'text', 'text': ''}) == empty
    assert parse({'type': None, 'attributes': ATA['attributes']}) == empty


def test_junk_raises_nothing_and_is_none():
    parse = _parse()
    for junk in (None, [], ['x'], 'x', 5, True, {'type': 5}, {'type': 'ata', 'attributes': 'x'},
                 {'type': 'ata', 'attributes': [None, 'x', 5, []]},
                 {'type': 'ata', 'attributes': [{'id': None, 'raw': {'a': 1}}]},
                 {'type': 'text', 'text': ['Temperature: 40 Celsius']},
                 {'type': 'nvme', 'percentage_used': 'x', 'media_errors': True, 'power_on_hours': [1]}):
        got = parse(junk)
        assert set(got) == SAMPLE_KEYS, junk
        assert all(v is None or isinstance(v, int) and not isinstance(v, bool) for k, v in got.items()
                   if k != 'health'), junk
    assert parse(None)['health'] is None


def test_a_number_beyond_sixty_four_bits_is_none_not_an_error():
    """SQLite keeps a 64-bit integer; a value it could not store is not made up."""
    parse = _parse()
    big = '9' * 1000
    got = parse({'type': 'ata', 'attributes': [{'id': '  5', 'raw': big}, {'id': '  9', 'name': 'Power_On_Hours', 'raw': 'x' * 9 + '7'}]})
    assert got['reallocated'] is None and got['hours'] == 7
    got = parse({'type': 'nvme', 'power_on_hours': int(big), 'media_errors': 2 ** 63, 'temperature': 2 ** 63 - 1})
    assert (got['hours'], got['media_errors'], got['temperature']) == (None, None, 2 ** 63 - 1)
    got = parse({'type': 'ata', 'attributes': [{'id': '194', 'name': 'Temperature_Celsius', 'raw': '18446744073709551615'}]})
    assert got['temperature'] is None
    assert parse({'type': 'text', 'text': f'Media and Data Integrity Errors:    {big}\n'})['media_errors'] is None


# --- disk_key ---------------------------------------------------------------------------

def test_a_disk_goes_by_its_by_id_link_then_its_serial_then_its_device_path():
    key = _fn('disk_key')
    by_id = '/dev/disk/by-id/ata-WDC_WD40EFRX-68N32N0_WD-WCC4E1234567'
    assert key({'by_id_link': by_id, 'serial': 'WD-WCC4E1234567', 'devpath': '/dev/sda'}) == by_id
    assert key({'by_id_link': '  ' + by_id + ' ', 'devpath': '/dev/sda'}) == by_id
    assert key({'serial': 'WD-Wcc4E1234567', 'devpath': '/dev/sda'}) == 'serial:wd-wcc4e1234567'
    assert key({'serial': ' S123 ', 'devpath': '/dev/sdb'}) == 'serial:s123'
    assert key({'devpath': '/dev/nvme0n1'}) == '/dev/nvme0n1'
    # 'unknown' is the serial Proxmox VE writes for a disk without one: several disks of a
    # node carry it, so it does not tell them apart
    assert key({'serial': 'unknown', 'devpath': '/dev/vdb'}) == '/dev/vdb'
    assert key({'serial': 'UNKNOWN', 'devpath': '/dev/vdc'}) == '/dev/vdc'
    assert key({'by_id_link': 5, 'serial': 7, 'devpath': '/dev/sdd'}) == '/dev/sdd'
    for junk in (None, 'sda', [], 5, {}, {'serial': ''}):
        assert key(junk) == '', junk


# --- the collector ----------------------------------------------------------------------

class Clock:
    """The wall clock and the monotonic clock of the collector, moved by hand."""

    def __init__(self, wall=T0):
        self.wall, self.mono = float(wall), 5000.0

    def now(self):
        return self.wall

    def elapsed(self):
        return self.mono

    def advance(self, seconds):
        self.wall += seconds
        self.mono += seconds


class Pve:
    """A Proxmox VE cluster as the collector sees it: its nodes, the disks each lists and
    what each answers to a SMART read. reads notes every call in its order."""
    cluster_type = 'proxmox'

    def __init__(self, name, nodes, connected=True, clock=None, smart_seconds=0.0):
        self.config = types.SimpleNamespace(name=name)
        self.is_connected = connected
        self.nodes = {node: {'status': status} for node, status in nodes.items()}
        self.clock, self.smart_seconds = clock, smart_seconds
        self.disks, self.smart, self.reads, self.caps = {}, {}, [], []

    def get_node_disks(self, node, **kw):
        self.reads.append(('disks', node))
        self.caps.append(('disks', kw.get('max_bytes'), kw.get('quiet'), kw.get('skipsmart')))
        return [dict(entry) for entry in self.disks.get(node, [])]

    def get_node_disk_smart(self, node, disk, **kw):
        self.reads.append(('smart', node, disk))
        self.caps.append(('smart', kw.get('max_bytes'), kw.get('quiet')))
        if self.clock is not None:
            self.clock.advance(self.smart_seconds)
        return self.smart.get((node, disk), {})


class Other:
    """A cluster of another kind in cluster_managers, connected, with nodes."""

    def __init__(self, name, cluster_type, nodes=('x1',)):
        self.cluster_type = cluster_type
        self.config = types.SimpleNamespace(name=name)
        self.is_connected = True
        self.nodes = {node: {'status': 'online'} for node in nodes}
        self.reads = []

    def get_node_disks(self, node, **kw):
        self.reads.append(('disks', node))
        return []

    def get_node_disk_smart(self, node, disk, **kw):
        self.reads.append(('smart', node, disk))
        return {}


def _disk(devpath, **fields):
    """A whole disk as /nodes/<n>/disks/list lists it."""
    entry = {'devpath': devpath, 'size': 480_000_000_000, 'type': 'hdd',
             'serial': 'S' + devpath.rsplit('/', 1)[-1].upper(), 'wwn': 'unknown', 'gpt': 1,
             'health': 'OK', 'wearout': 'N/A', 'vendor': 'SEAGATE', 'model': 'ST4800MM0016',
             'rpm': 7200, 'mounted': 1}
    entry.update(fields)
    return entry


ON = {'smart_history_enabled': True}
OFF = {'smart_history_enabled': False}


class Estate:
    """The collector on its clocks, on an active instance, with its clusters to set. The
    module is looked for at the first use, so a tree without it fails in the test and not
    at the setup of the fixture."""

    def __init__(self, monkeypatch, db):
        self._monkeypatch, self.db = monkeypatch, db
        self.clock, self.clusters, self._wired = Clock(), {}, False

    @property
    def mod(self):
        assert smart_history is not None, 'pegaprox/background/smart_history.py is missing'
        if not self._wired:
            self._wired = True
            self._monkeypatch.setattr(smart_history, '_now', self.clock.now)
            self._monkeypatch.setattr(smart_history, '_mono', self.clock.elapsed)
            self._monkeypatch.setattr(smart_history, '_cursor', {}, raising=False)
            self._monkeypatch.setattr(smart_history, '_held', {'on': False}, raising=False)
            self._monkeypatch.setattr(smart_history, '_last_prune', None, raising=False)
            self._monkeypatch.setattr(ha, 'is_active', lambda: True)
        return smart_history

    def use(self, **clusters):
        self.clusters = clusters
        self._monkeypatch.setattr(self.mod, 'cluster_managers', clusters)


@pytest.fixture
def estate(monkeypatch, db):
    return Estate(monkeypatch, db)


def _pass(estate, **kw):
    return estate.mod.collect_pass(**kw)


def _history(db):
    history = getattr(db, 'smart_history', None)
    assert history, 'the database has no smart_history()'
    return history


def test_the_switch_is_off_by_default_and_nothing_is_read(estate):
    pve = Pve('Lab', {'pve1': 'online'})
    estate.use(lab=pve)
    # no settings handed over: the stored ones are read, and a fresh database has the default
    assert _pass(estate) == dict(EMPTY, skipped='disabled')
    assert _pass(estate, settings=OFF) == dict(EMPTY, skipped='disabled')
    # the stored 'false' of a form is not the truth of Python
    assert _pass(estate, settings={'smart_history_enabled': 'false'}) == dict(EMPTY, skipped='disabled')
    assert _pass(estate, settings={}) == dict(EMPTY, skipped='disabled')
    assert _pass(estate, settings=None) == dict(EMPTY, skipped='disabled')
    assert pve.reads == []
    # the spellings a save may have left
    for on in (True, 'true', 'on', 1):
        assert _pass(estate, settings={'smart_history_enabled': on})['skipped'] is None, on
    # one look at the disk list of pve1 per pass, and nothing else to read there
    assert pve.reads == [('disks', 'pve1')] * 4


def test_one_smart_read_per_whole_disk_and_one_sample_for_each(estate, db):
    pve = Pve('Lab', {'pve1': 'online'}, clock=estate.clock)
    nvme_id = '/dev/disk/by-id/nvme-SAMSUNG_MZVLB1T0HBLB-00000S4'
    no_size = _disk('/dev/sdc')
    del no_size['size']
    pve.disks['pve1'] = [
        _disk('/dev/sda'),
        _disk('/dev/nvme0n1', type='nvme', wearout=98, by_id_link=nvme_id, serial='S4', health='PASSED'),
        _disk('/dev/sr0', type='cdrom'),                                      # an optical drive
        _disk('/dev/sdb', size=0),                                            # no bytes to read
        no_size,                                                              # the size is missing
        _disk('/dev/sda1', type='partition', parent='/dev/sda', serial=''),   # a partition
        {'type': 'hdd', 'size': 100, 'serial': 'S1'},                         # no device path
        _disk('mapper/mpatha'),                                               # not under /dev/
        _disk('/dev/sdd'),                                                    # answers nothing
        _disk('/dev/sde', size='480000000000'),                               # the size as text
    ]
    for entry in pve.disks['pve1']:
        pve.smart[('pve1', entry.get('devpath'))] = ATA
    pve.smart[('pve1', '/dev/nvme0n1')] = NVME_TEXT
    del pve.smart[('pve1', '/dev/sdd')]
    estate.use(lab=pve)

    summary = _pass(estate, settings=ON)

    # the list once, then one SMART read per whole disk in the order of the list
    assert pve.reads == [('disks', 'pve1'), ('smart', 'pve1', '/dev/sda'), ('smart', 'pve1', '/dev/nvme0n1'),
                         ('smart', 'pve1', '/dev/sdd'), ('smart', 'pve1', '/dev/sde')]
    # four disks read, three samples: /dev/sdd answered nothing
    assert summary == dict(EMPTY, clusters=1, nodes=1, disks=4, rows=3, silent=1, skipped=None)
    history = _history(db)
    sda, = history('lab', 'pve1', 'serial:ssda', 0)
    assert (sda['ts'], sda['health'], sda['reallocated'], sda['pending'], sda['hours'], sda['temperature']) == \
        (T0, 'PASSED', 37, 0, 12, 31)
    assert (sda['wearout'], sda['media_errors']) == (None, None)
    nvme, = history('lab', 'pve1', nvme_id, 0)
    assert (nvme['health'], nvme['wearout'], nvme['media_errors'], nvme['temperature'], nvme['hours']) == \
        ('PASSED', 98, 0, 40, 1234)
    # the disk that answered nothing has no row, and no row of zeros either
    assert history('lab', 'pve1', 'serial:ssdd', 0) == []
    for gone in ('serial:SSR0', 'serial:SDB', 'serial:SSDC', 'serial:SSDA1', 'serial:S1', 'mapper/mpatha'):
        assert history('lab', 'pve1', gone, 0) == [], gone


def test_a_value_sqlite_could_not_hold_is_none_and_loses_no_sample(estate, db):
    pve = Pve('Lab', {'pve1': 'online'}, clock=estate.clock)
    pve.disks['pve1'] = [_disk('/dev/sda'), _disk('/dev/sdb')]
    pve.smart[('pve1', '/dev/sda')] = ATA
    pve.smart[('pve1', '/dev/sdb')] = {'type': 'ata', 'health': 'x' * 500,
                                       'attributes': [{'id': '  5', 'raw': '9' * 1000},
                                                      {'id': '  9', 'name': 'Power_On_Hours', 'raw': '5h'}]}
    estate.use(lab=pve)
    summary = _pass(estate, settings=ON)
    assert (summary['disks'], summary['rows']) == (2, 2)
    sdb, = _history(db)('lab', 'pve1', 'serial:ssdb', 0)
    assert (sdb['health'], sdb['reallocated'], sdb['hours']) == ('x' * 40, None, 5)


def test_an_esxi_host_an_xcp_ng_pool_and_a_disconnected_cluster_are_not_asked(estate):
    esx = Other('esx1', 'esxi')
    pool = Other('xcp1', 'xcpng')
    off = Pve('Dark', {'pve1': 'online'}, connected=False)
    off.disks['pve1'] = [_disk('/dev/sda')]
    lab = Pve('Lab', {'pve1': 'online'}, clock=estate.clock)
    lab.disks['pve1'] = [_disk('/dev/sda')]
    lab.smart[('pve1', '/dev/sda')] = ATA
    estate.use(esx=esx, xcp=pool, dark=off, lab=lab)

    summary = _pass(estate, settings=ON)

    assert (summary['clusters'], summary['nodes'], summary['disks'], summary['rows']) == (1, 1, 1, 1)
    assert lab.reads == [('disks', 'pve1'), ('smart', 'pve1', '/dev/sda')]
    for other in (esx, pool, off):
        assert other.reads == [], other


def test_a_paused_cluster_is_not_asked(estate):
    paused = Pve('Maintenance', {'pve1': 'online'})
    paused.config.paused = True
    paused.disks['pve1'] = [_disk('/dev/sda')]
    lab = Pve('Lab', {'pve1': 'online'}, clock=estate.clock)
    lab.disks['pve1'] = [_disk('/dev/sda')]
    lab.smart[('pve1', '/dev/sda')] = ATA
    estate.use(maintenance=paused, lab=lab)

    assert _pass(estate, settings=ON)['rows'] == 1
    assert paused.reads == [] and len(lab.reads) == 2


def test_only_the_online_nodes_of_a_cluster_are_asked(estate):
    lab = Pve('Lab', {'pve1': 'online', 'pve2': 'offline', 'pve3': 'unknown'}, clock=estate.clock)
    for node in ('pve1', 'pve2', 'pve3'):
        lab.disks[node] = [_disk('/dev/sda')]
        lab.smart[(node, '/dev/sda')] = ATA
    estate.use(lab=lab)

    summary = _pass(estate, settings=ON)

    assert (summary['clusters'], summary['nodes'], summary['disks'], summary['rows']) == (1, 1, 1, 1)
    assert lab.reads == [('disks', 'pve1'), ('smart', 'pve1', '/dev/sda')]


def test_a_standby_reads_nothing(estate, monkeypatch):
    estate.mod      # wires the active instance first
    monkeypatch.setattr(ha, 'is_active', lambda: False)
    lab = Pve('Lab', {'pve1': 'online'}, clock=estate.clock)
    lab.disks['pve1'] = [_disk('/dev/sda')]
    estate.use(lab=lab)
    assert _pass(estate, settings=ON) == dict(EMPTY, skipped='standby')
    assert lab.reads == []
    # the switch comes first: off is off, whatever the instance is
    assert _pass(estate, settings=OFF) == dict(EMPTY, skipped='disabled')


def test_the_node_budget_stops_the_reads_of_that_node(estate):
    assert getattr(estate.mod, 'NODE_BUDGET', None) == 45, 'NODE_BUDGET'
    # every SMART read takes twenty seconds of the collector's clock
    lab = Pve('Lab', {'pve1': 'online', 'pve2': 'online'}, clock=estate.clock, smart_seconds=20.0)
    lab.disks['pve1'] = [_disk(f'/dev/sd{c}') for c in 'abcdefghij']
    lab.disks['pve2'] = [_disk('/dev/nvme0n1')]
    for node, disks in lab.disks.items():
        for entry in disks:
            lab.smart[(node, entry['devpath'])] = ATA
    estate.use(lab=lab)

    summary = _pass(estate, settings=ON)

    # 0 s, 20 s and 40 s are within the 45 s of pve1; the next read would start at 60 s
    assert [r[2] for r in lab.reads if r[:2] == ('smart', 'pve1')] == ['/dev/sda', '/dev/sdb', '/dev/sdc']
    # pve2 has a budget of its own
    assert [r[2] for r in lab.reads if r[:2] == ('smart', 'pve2')] == ['/dev/nvme0n1']
    assert (summary['nodes'], summary['disks'], summary['rows']) == (2, 4, 4)
    assert summary['seconds'] == 80.0


def test_no_more_than_disk_max_disks_of_a_node_are_read(estate):
    assert getattr(estate.mod, 'DISK_MAX', None) == 48, 'DISK_MAX'
    lab = Pve('Lab', {'pve1': 'online', 'pve2': 'online'}, clock=estate.clock)
    lab.disks['pve1'] = [_disk(f'/dev/sd{i}') for i in range(60)]
    lab.disks['pve2'] = [_disk('/dev/nvme0n1')]
    for node, disks in lab.disks.items():
        for entry in disks:
            lab.smart[(node, entry['devpath'])] = ATA
    estate.use(lab=lab)

    summary = _pass(estate, settings=ON)

    assert [r[2] for r in lab.reads if r[:2] == ('smart', 'pve1')] == [f'/dev/sd{i}' for i in range(48)]
    assert (summary['disks'], summary['rows']) == (49, 49)


def test_the_summary_counts_the_clusters_nodes_reads_and_samples(estate, db):
    lab = Pve('Lab', {'pve1': 'online', 'pve2': 'online', 'pve3': 'offline'}, clock=estate.clock)
    branch = Pve('Branch', {'b1': 'online'}, clock=estate.clock)
    lab.disks['pve1'] = [_disk('/dev/sda'), _disk('/dev/sdb')]
    lab.disks['pve2'] = [_disk('/dev/sda'), _disk('/dev/sdb')]
    branch.disks['b1'] = [_disk('/dev/nvme0n1')]
    lab.smart[('pve1', '/dev/sda')] = lab.smart[('pve1', '/dev/sdb')] = ATA
    lab.smart[('pve2', '/dev/sda')] = ATA                      # pve2/sdb answers nothing
    branch.smart[('b1', '/dev/nvme0n1')] = NVME_TEXT
    estate.use(lab=lab, branch=branch)

    later = T0 + 15 * 60
    estate.clock.advance(15 * 60)
    summary = _pass(estate, now=later, settings=ON)

    assert summary == dict(EMPTY, clusters=2, nodes=3, disks=5, rows=4, silent=1, skipped=None)
    history = _history(db)
    # every sample of a pass carries the time of the pass, whatever the node
    assert [r['ts'] for r in history('lab', 'pve2', 'serial:ssda', 0)] == [later]
    assert [r['ts'] for r in history('branch', 'b1', 'serial:snvme0n1', 0)] == [later]
    assert history('lab', 'pve2', 'serial:ssdb', 0) == []


def test_a_cluster_whose_disk_list_raises_costs_the_pass_its_samples_only(estate):
    """A node list that raises is that node without samples this pass, not a failed pass."""
    lab = Pve('Lab', {'pve1': 'online', 'pve2': 'online'}, clock=estate.clock)
    branch = Pve('Branch', {'b1': 'online'}, clock=estate.clock)
    broken = Pve('Broken', {'pve9': 'online'}, clock=estate.clock)
    lab.disks['pve2'] = [_disk('/dev/sda')]
    branch.disks['b1'] = [_disk('/dev/sda')]
    lab.smart[('pve2', '/dev/sda')] = branch.smart[('b1', '/dev/sda')] = ATA

    def no_list(node, **kw):
        raise RuntimeError('the node did not answer')
    broken.get_node_disks = no_list
    estate.use(lab=lab, branch=branch, broken=broken)

    summary = _pass(estate, settings=ON)

    assert (summary['clusters'], summary['nodes'], summary['disks'], summary['rows']) == (3, 4, 2, 2)
    assert broken.reads == [] and summary['skipped'] is None


def test_a_pass_prunes_first_and_keeps_its_own_samples(estate, db, monkeypatch):
    """Before it reads, the pass drops what is older than the retention."""
    lab = _one_disk(estate)
    _add = getattr(db, 'add_smart_samples', None)
    assert _add, 'the database has no add_smart_samples()'
    prune = getattr(db, 'prune_smart_history', None)
    assert prune, 'the database has no prune_smart_history()'
    when = []
    monkeypatch.setattr(db, 'prune_smart_history', lambda now: when.append(len(lab.reads)) or prune(now))
    old = T0 - 40 * 86400
    _add('lab', 'pve1', [('serial:ssda', '/dev/sda', old, 'OK', 97, 0, 0, None, 30, 1)])
    _add('other', 'pve1', [('serial:x', '/dev/sdb', old, 'OK', 97, 0, 0, None, 30, 1)])
    assert _pass(estate, settings=ON)['rows'] == 1
    assert when == [0], 'the pass read a disk before it pruned'
    history = _history(db)
    # of a cluster the pass does not know either: the pruning is of the table
    assert history('other', 'pve1', 'serial:x', 0) == []
    assert [r['ts'] for r in history('lab', 'pve1', 'serial:ssda', 0)] == [T0]


# --- the loop ---------------------------------------------------------------------------

LOOK = dict(smart_history_enabled=True, smart_history_interval=15)


def _ticker(estate, monkeypatch):
    monkeypatch.setattr(estate.mod, '_last_pass', None)
    return _fn('tick')


def _one_disk(estate):
    lab = Pve('Lab', {'pve1': 'online'}, clock=estate.clock)
    lab.disks['pve1'] = [_disk('/dev/sda')]
    lab.smart[('pve1', '/dev/sda')] = ATA
    estate.use(lab=lab)
    return lab


def test_the_loop_passes_only_once_the_interval_is_over(estate, monkeypatch):
    tick = _ticker(estate, monkeypatch)
    lab = _one_disk(estate)
    # the first look passes at once: nothing was collected yet
    assert tick(settings=LOOK)['rows'] == 1
    estate.clock.advance(14 * 60)
    assert tick(settings=LOOK) is None
    assert len(lab.reads) == 2
    estate.clock.advance(60)
    assert tick(settings=LOOK)['rows'] == 1          # one sample, the one of this pass
    assert len(lab.reads) == 4
    # one look right after a pass is not another one
    assert tick(settings=LOOK) is None and len(lab.reads) == 4


def test_the_interval_is_read_again_on_every_look(estate, monkeypatch):
    tick = _ticker(estate, monkeypatch)
    lab = _one_disk(estate)
    assert tick(settings=LOOK)['rows'] == 1
    estate.clock.advance(5 * 60)
    # five minutes are enough now
    assert tick(settings=dict(LOOK, smart_history_interval=5))['rows'] == 1
    assert len(lab.reads) == 4
    # thirty are asked for: not before half an hour after the last pass (T0 + 5 min)
    for minutes in (10, 15, 20, 25, 30):
        estate.clock.advance(5 * 60)
        assert tick(settings=dict(LOOK, smart_history_interval=30)) is None, minutes
    estate.clock.advance(5 * 60)
    assert tick(settings=dict(LOOK, smart_history_interval=30))['rows'] == 1
    assert len(lab.reads) == 6


def test_a_look_without_the_switch_on_reads_nothing_and_is_no_pass(estate, monkeypatch):
    tick = _ticker(estate, monkeypatch)
    lab = _one_disk(estate)
    assert tick(settings=OFF) is None
    assert tick(settings={}) is None
    assert tick(settings=dict(LOOK, smart_history_enabled='false')) is None
    assert lab.reads == []
    # switched on in between: the first pass does not wait for the interval
    estate.clock.advance(60)
    assert tick(settings=LOOK)['rows'] == 1


def test_a_skipped_look_is_no_pass_so_a_promoted_standby_collects_at_once(estate, monkeypatch):
    tick = _ticker(estate, monkeypatch)
    lab = _one_disk(estate)
    monkeypatch.setattr(ha, 'is_active', lambda: False)
    assert tick(settings=LOOK) == dict(EMPTY, skipped='standby')
    estate.clock.advance(60)
    assert tick(settings=LOOK) == dict(EMPTY, skipped='standby')
    assert lab.reads == []
    monkeypatch.setattr(ha, 'is_active', lambda: True)
    assert tick(settings=LOOK)['rows'] == 1


def test_the_retention_runs_on_while_the_collector_is_off_and_on_a_standby(estate, db, monkeypatch):
    """Pruned only before a pass, the samples stayed for good once the collector was switched
    off, and on a standby, which keeps the table it filled as the active. Where no pass runs
    the loop prunes once an hour all the same, thinning included."""
    tick = _ticker(estate, monkeypatch)
    lab = _one_disk(estate)
    add, history = db.add_smart_samples, _history(db)

    def old(key):
        add('lab', 'pve1', [(key, '/dev/sdz', int(estate.clock.wall) - 40 * 86400, 'OK', 97, 0, 0, None, 30, 1)])
    old('serial:a')
    # two samples of one hour two days ago: the second goes with the thinning
    day2 = (int(estate.clock.wall) - 2 * 86400) // 3600 * 3600
    add('lab', 'pve1', [('serial:b', '/dev/sdy', day2 + 60, 'OK', 97, 0, 0, None, 30, 1),
                        ('serial:b', '/dev/sdy', day2 + 960, 'OK', 97, 0, 0, None, 30, 1)])
    assert tick(settings=OFF) is None
    assert history('lab', 'pve1', 'serial:a', 0) == []
    assert [r['ts'] for r in history('lab', 'pve1', 'serial:b', 0)] == [day2 + 60]
    assert lab.reads == [], 'switched off, a cluster was asked'
    # once an hour, not on every look
    old('serial:c')
    estate.clock.advance(1800)
    assert tick(settings=OFF) is None and len(history('lab', 'pve1', 'serial:c', 0)) == 1
    estate.clock.advance(1800)
    assert tick(settings=OFF) is None and history('lab', 'pve1', 'serial:c', 0) == []
    # a standby with the switch on reads nothing and prunes the same way
    monkeypatch.setattr(ha, 'is_active', lambda: False)
    old('serial:d')
    estate.clock.advance(3600)
    assert tick(settings=LOOK) == dict(EMPTY, skipped='standby')
    assert history('lab', 'pve1', 'serial:d', 0) == [] and lab.reads == []


def test_the_retention_is_thirty_days_unless_the_environment_says_otherwise(estate, db, monkeypatch):
    """PEGAPROX_SMART_HISTORY_RETENTION_DAYS, 7 to 365 as the metrics history takes its own;
    what is no whole number is the thirty days of RETENTION_DAYS."""
    mod = estate.mod
    for raw, days in ((None, 30), ('60', 60), (' 90 ', 90), ('3', 7), ('9999', 365), ('abc', 30), ('', 30), ('2.5', 30)):
        if raw is None:
            monkeypatch.delenv('PEGAPROX_SMART_HISTORY_RETENTION_DAYS', raising=False)
        else:
            monkeypatch.setenv('PEGAPROX_SMART_HISTORY_RETENTION_DAYS', raw)
        assert mod.retention_days() == days, raw
    monkeypatch.setenv('PEGAPROX_SMART_HISTORY_RETENTION_DAYS', '60')
    now = int(estate.clock.wall)
    db.add_smart_samples('lab', 'pve1', [('serial:a', '/dev/sda', now - 40 * 86400, 'OK', 97, 0, 0, None, 30, 1),
                                         ('serial:a', '/dev/sda', now - 70 * 86400, 'OK', 97, 0, 0, None, 30, 1)])
    db.prune_smart_history(now)
    assert [r['ts'] for r in _history(db)('lab', 'pve1', 'serial:a', 0)] == [now - 40 * 86400]


def test_the_loop_survives_a_failing_pass_says_so_and_ends_at_the_stop_flag(monkeypatch, caplog):
    mod = _mod()
    stop = threading.Event()
    looks = []

    def tick():
        looks.append(1)
        if len(looks) == 1:
            raise RuntimeError('a pass blew up')
        stop.set()

    monkeypatch.setattr(mod, 'tick', tick)
    monkeypatch.setattr(mod, 'TICK', 0.01)
    monkeypatch.setattr(mod, '_stop', stop)
    caplog.set_level(logging.ERROR, logger='pegaprox.background.smart_history')
    mod._loop()
    assert len(looks) == 2
    assert 'a pass blew up' in caplog.text


def test_a_pass_logs_one_line(estate, monkeypatch, caplog):
    _one_disk(estate)
    caplog.set_level(logging.INFO, logger='pegaprox.background.smart_history')
    summary = _pass(estate, settings=ON)
    said = [r.getMessage() for r in caplog.records
            if r.levelno == logging.INFO and r.name == 'pegaprox.background.smart_history']
    assert len(said) == 1, said
    for figure in ('1 cluster', '1 node', '1 disk', '1 sample'):
        assert figure in said[0], (figure, said[0])
    assert summary['skipped'] is None


def test_the_loop_runs_as_one_daemon_thread_until_it_is_stopped(monkeypatch):
    mod = _mod()
    wall, passes = [T0], []
    stop = threading.Event()

    def collect(*args, **kw):
        passes.append(kw)
        if len(passes) == 2:
            stop.set()

    monkeypatch.setattr(mod, 'collect_pass', collect)
    monkeypatch.setattr(mod, '_settings', lambda: LOOK)
    monkeypatch.setattr(mod, '_now', lambda: wall[0])
    monkeypatch.setattr(mod, '_mono', lambda: wall[0])
    monkeypatch.setattr(mod, 'TICK', 0.01)
    monkeypatch.setattr(mod, '_stop', stop)
    monkeypatch.setattr(mod, '_thread', None)
    monkeypatch.setattr(mod, '_last_pass', None)
    mod.start_smart_history_thread()
    first = mod._thread
    try:
        # the first thread is alive: a second start starts nothing
        mod.start_smart_history_thread()
        assert mod._thread is first
        assert first.daemon and first.name == 'smart-history'
        deadline = time.time() + 5
        while not passes and time.time() < deadline:
            time.sleep(0.02)
        assert len(passes) == 1
        # sixteen minutes later on the wall clock the next look passes
        wall[0] = T0 + 16 * 60
        while len(passes) < 2 and time.time() < deadline:
            time.sleep(0.02)
        assert len(passes) == 2
    finally:
        mod.stop_smart_history_thread()
    first.join(5)
    assert not first.is_alive()


# --- what the review and the security audit found ------------------------------------------

def test_a_number_is_looked_at_up_to_text_max_characters():
    """A longer text is no number, before any regular expression or float() sees it: on a
    run of digits the expression costs the square of its length, on the one thread
    everything runs on."""
    mod = _mod()
    text_max = getattr(mod, 'TEXT_MAX', None)
    assert text_max, 'a number is looked at however long it is: there is no TEXT_MAX'
    assert 16 <= text_max <= 64, text_max
    edge = text_max - 1
    assert mod._whole('0' * edge + '5') == 5 and mod._first('x' * (edge - 1) + '7') == 7
    # one character more, with leading zeros so that the number itself would be small
    assert mod._whole('0' * text_max + '5') is None, 'a number past TEXT_MAX is read'
    assert mod._first('x' * text_max + '7') is None and mod._first('7' * 60) is None
    assert mod._life_left('1' * 60) is None and mod.clamp_interval('1' * 100, default=None) is None


def test_a_whole_number_in_text_is_read_exactly_as_the_same_number_in_json():
    """A counter handed out as text is no float: 2**53 + 1 stays itself and the top of 64
    bits is kept, as the same numbers as JSON integers are. A number with a fraction is
    still cut at the point."""
    whole = _mod()._whole
    for number in (9007199254740993, 2 ** 63 - 1, -(2 ** 63), 1234567890123456789):
        assert whole(str(number)) == number == whole(number), number
    assert whole('+42') == 42 and whole('1,234') == 1234 and whole('007') == 7
    assert whole(str(2 ** 63)) is None and whole(str(-(2 ** 63) - 1)) is None
    for text, number in (('12.9', 12), ('-12.9', -12), ('.5', 0), ('7.', 7), ('1e3', 1000), ('2.5E1', 25)):
        assert whole(text) == number, text
    for junk in ('', '-', '+', '1.2.3', '1e', 'e3', '1 2', '0x10', '1_000', '--1'):
        assert whole(junk) is None, junk


def test_the_percent_of_life_left_is_never_negative():
    parse = _parse()
    for used in (100, 100.0, '100', 101, 101.5, '250', 1e300):
        assert parse(dict(NVME_KEYS, percentage_used=used))['wearout'] == 0, used
    for used, left in ((0, 100), (-5, 100), (2.5, 97), ('3', 97), ('1,000', 0)):
        assert parse(dict(NVME_KEYS, percentage_used=used))['wearout'] == left, used
    # no finite number is no percent: not the infinity of a broken answer
    for used in (float('inf'), float('-inf'), float('nan'), 'Infinity', 'NaN'):
        assert parse(dict(NVME_KEYS, percentage_used=used))['wearout'] is None, used


def test_a_long_run_of_digits_costs_no_time(tmp_path):
    """A hostile or broken cluster answer with a number of 100,000 digits: read at once as
    none, not a minute of regular expression for every pass and every restart."""
    code = ("from pegaprox.background import smart_history as s; "
            "print(s._whole('1' * 100000 + ','), s.parse_smart({'type': 'nvme', 'temperature': '9' * 100000 + ','})['temperature'])")
    try:
        out = subprocess.run([sys.executable, '-c', code], cwd=str(tmp_path), capture_output=True, text=True,
                             timeout=20, env=dict(os.environ, PYTHONPATH=ROOT, PYTHONDONTWRITEBYTECODE='1'))
    except subprocess.TimeoutExpired:
        assert False, 'a number of 100,000 digits was still being read after twenty seconds'
    assert out.returncode == 0, out.stderr[-400:]
    assert out.stdout.split() == ['None', 'None'], out.stdout


def test_hours_and_temperature_are_read_only_under_the_name_that_means_them():
    """Attribute 9 counts hours, minutes or seconds by what a disk calls it, and 194 may be
    a tenfold: under another name the raw value would be a wrong number, not none."""
    parse = _parse()

    def ata(nine, one_nine_four):
        return {'type': 'ata', 'attributes': [{'id': '  9', 'name': nine, 'raw': '65535'},
                                              {'id': '194', 'name': one_nine_four, 'raw': '410'}]}
    good = ata('Power_On_Hours', 'Temperature_Celsius')
    assert (parse(good)['hours'], parse(good)['temperature']) == (65535, 410)
    for other in ('Power_On_Minutes', 'Power_On_Seconds', 'Power_On_Half_Minutes', None, 5):
        assert parse(ata(other, 'Temperature_Celsius'))['hours'] is None, other
    for other in ('Temperature_Celsius_X10', 'Airflow_Temperature_Cel', None):
        assert parse(ata('Power_On_Hours', other))['temperature'] is None, other
    # the sectors are plain counts, whatever the disk calls them
    assert parse(ATA)['reallocated'] == 37 and parse(ATA)['pending'] == 0


def test_no_disk_goes_by_a_name_longer_than_the_table_keeps():
    key, mod = _fn('disk_key'), _mod()
    assert key({'by_id_link': '/dev/disk/by-id/' + 'x' * 300, 'devpath': '/dev/sda'}) == ''
    assert key({'serial': 'S' * 300, 'devpath': '/dev/sda'}) == ''
    assert key({'devpath': '/dev/' + 'p' * 300}) == ''
    assert key({'devpath': 'not/dev/sda'}) == '' and key({'devpath': 5}) == '' and key({'devpath': ''}) == ''
    fit = '/dev/disk/by-id/' + 'x' * (mod.KEY_MAX - 17)
    assert key({'by_id_link': fit}) == fit and key({'devpath': '/dev/' + 'p' * (mod.PATH_MAX - 5)}) == '/dev/' + 'p' * (mod.PATH_MAX - 5)
    # 'partition' as the tests wrote it before, and 'part' as Proxmox VE writes it
    assert _fn('_whole_disk')(_disk('/dev/sda1', type='part', parent='/dev/sda')) is None
    assert _fn('_whole_disk')(_disk('/dev/sda1', type='part')) is None
    assert _fn('_whole_disk')(_disk('/dev/' + 'p' * 300)) is None


def test_the_collector_reads_the_answers_only_up_to_a_cap_and_quietly(estate):
    lab = _one_disk(estate)
    mod = _mod()
    _pass(estate, settings=ON)
    assert getattr(mod, 'LIST_MAX', None) and getattr(mod, 'SMART_MAX', None), 'the collector reads an answer of any size'
    # the list without smartctl on every disk: the SMART reads are the collector's, one by one
    assert lab.caps == [('disks', mod.LIST_MAX, True, True), ('smart', mod.SMART_MAX, True)]
    assert mod.LIST_MAX <= 4 << 20 and mod.SMART_MAX <= 1 << 20 and mod.NODES_MAX <= 128


def test_the_wear_comes_from_the_smart_answer_since_the_list_runs_no_smartctl(estate, db):
    """Read with skipsmart, the list says wearout N/A and health UNKNOWN of every disk, as
    Proxmox VE answers then: the wear of the history comes from each SMART answer, and only
    for the disk types the list would read one for."""
    pve = Pve('Lab', {'pve1': 'online'}, clock=estate.clock)
    pve.disks['pve1'] = [_disk('/dev/sda', type='ssd', health='UNKNOWN'),
                         _disk('/dev/sdb', type='hdd', health='UNKNOWN'),
                         _disk('/dev/nvme0n1', type='nvme', health='UNKNOWN')]
    pve.smart[('pve1', '/dev/sda')] = pve.smart[('pve1', '/dev/sdb')] = _worn(('Wear_Leveling_Count', 93))
    pve.smart[('pve1', '/dev/nvme0n1')] = NVME_TEXT
    estate.use(lab=pve)
    assert _pass(estate, settings=ON)['rows'] == 3
    assert pve.caps[0] == ('disks', _mod().LIST_MAX, True, True)
    history = _history(db)
    got = {key: [r['wearout'] for r in history('lab', 'pve1', key, 0)]
           for key in ('serial:ssda', 'serial:ssdb', 'serial:snvme0n1')}
    assert got == {'serial:ssda': [93], 'serial:ssdb': [None], 'serial:snvme0n1': [98]}, got


def test_an_nvme_namespace_over_a_fabric_is_not_asked(estate, db):
    """PVE::Diskmanage::get_disks asks no SMART of an NVMe namespace over a fabric, as a
    query there can stall while a path recovers; the collector does not either. A local
    NVMe disk and a SAS disk are asked."""
    pve = Pve('Lab', {'pve1': 'online'}, clock=estate.clock)
    pve.disks['pve1'] = [_disk('/dev/nvme0n1', type='nvme', transport='nvme'),
                         _disk('/dev/nvme1n1', type='nvme', transport='nvme-fc'),
                         _disk('/dev/nvme2n1', type='nvme', transport='nvme-tcp'),
                         _disk('/dev/nvme3n1', type='nvme', transport='nvme-rdma'),
                         _disk('/dev/sda', transport='sas')]
    for entry in pve.disks['pve1']:
        pve.smart[('pve1', entry['devpath'])] = NVME_TEXT if 'nvme' in entry['devpath'] else ATA
    estate.use(lab=pve)
    summary = _pass(estate, settings=ON)
    assert [r[2] for r in pve.reads if r[0] == 'smart'] == ['/dev/nvme0n1', '/dev/sda']
    assert (summary['disks'], summary['rows']) == (2, 2)


def test_an_answer_that_says_nothing_is_no_sample(estate, db):
    pve = Pve('Lab', {'pve1': 'online'}, clock=estate.clock)
    pve.disks['pve1'] = [_disk('/dev/sda'), _disk('/dev/sdb')]
    pve.smart[('pve1', '/dev/sda')] = {'type': 'text', 'text': 'SMART attributes not available'}
    pve.smart[('pve1', '/dev/sdb')] = {'type': 'ata', 'attributes': [], 'health': ' '}
    estate.use(lab=pve)
    summary = _pass(estate, settings=ON)
    assert (summary['disks'], summary['rows'], summary.get('silent', 'not counted')) == (2, 0, 2)
    assert _history(db)('lab', 'pve1', 'serial:ssda', 0) == []


def test_a_disk_without_smart_and_a_failed_read_store_no_row(estate, db):
    """What Proxmox VE really answers for them: API2/Disks.pm fills in health UNKNOWN where
    smartctl said none, and since pve-storage 0d2df304 a failed read is 200 with only that.
    A RAID volume, a USB bridge or a virtual disk would store a row of nulls every pass, and
    so would a disk whose SMART is switched off, health SMART Disabled and nothing else."""
    pve = Pve('Lab', {'pve1': 'online'}, clock=estate.clock)
    said = {
        '/dev/sda': {'health': 'UNKNOWN'},                                     # the read failed
        '/dev/sdb': {'health': 'UNKNOWN', 'type': None},                       # smartctl said nothing
        '/dev/sdc': {'health': 'UNKNOWN', 'type': 'text',
                     'text': 'Read SMART Data failed: scsi error badly formed scsi parameters\n'},
        '/dev/sdd': {'health': 'unknown', 'type': 'ata', 'attributes': []},
        # no health line, but values: a sample, with the health Proxmox VE filled in
        '/dev/sde': dict(ATA, health='UNKNOWN'),
        # SMART switched off: smartctl -H says so and nothing else
        '/dev/sdf': {'health': 'SMART Disabled', 'type': None},
        '/dev/sdg': {'health': 'smart disabled'},
        # values beside it are a sample all the same
        '/dev/sdh': dict(ATA, health='SMART Disabled'),
    }
    pve.disks['pve1'] = [_disk(devpath) for devpath in said]
    for devpath, answer in said.items():
        pve.smart[('pve1', devpath)] = answer
    estate.use(lab=pve)
    summary = _pass(estate, settings=ON)
    assert (summary['disks'], summary['rows'], summary['silent']) == (8, 2, 6)
    history = _history(db)
    for gone in ('sda', 'sdb', 'sdc', 'sdd', 'sdf', 'sdg'):
        assert history('lab', 'pve1', 'serial:s' + gone, 0) == [], gone
    sde, = history('lab', 'pve1', 'serial:ssde', 0)
    assert (sde['health'], sde['reallocated']) == ('UNKNOWN', 37)
    sdh, = history('lab', 'pve1', 'serial:ssdh', 0)
    assert (sdh['health'], sdh['reallocated']) == ('SMART Disabled', 37)


def test_two_disks_of_a_node_that_go_by_one_name_are_left_out(estate, db):
    """Two disks of one list read with one serial: one history would hold two disks, so
    neither gets a sample. A disk swapped for another between two passes is not told apart
    by its device path; it goes by its by-id link or its serial where the list has one."""
    lab = Pve('Lab', {'pve1': 'online'}, clock=estate.clock)
    lab.disks['pve1'] = [_disk('/dev/sda', serial='same'), _disk('/dev/sdb', serial='SAME'), _disk('/dev/sdc')]
    for devpath in ('/dev/sda', '/dev/sdb', '/dev/sdc'):
        lab.smart[('pve1', devpath)] = ATA
    estate.use(lab=lab)
    summary = _pass(estate, settings=ON)
    assert [r for r in lab.reads if r[0] == 'smart'] == [('smart', 'pve1', '/dev/sdc')]
    assert (summary['disks'], summary['rows'], summary.get('twins', 'not counted')) == (1, 1, 2)
    assert _history(db)('lab', 'pve1', 'serial:same', 0) == []


def test_the_next_pass_of_a_node_goes_on_where_the_last_one_stopped(estate):
    """A node whose disks take longer than the budget: every disk gets its turn over the
    passes, not the first ones again and again."""
    lab = Pve('Lab', {'pve1': 'online'}, clock=estate.clock, smart_seconds=20.0)
    lab.disks['pve1'] = [_disk(f'/dev/sd{c}') for c in 'abcdef']
    for entry in lab.disks['pve1']:
        lab.smart[('pve1', entry['devpath'])] = ATA
    estate.use(lab=lab)

    def read():
        return [r[2] for r in lab.reads if r[0] == 'smart']
    first = _pass(estate, settings=ON)
    assert read() == ['/dev/sda', '/dev/sdb', '/dev/sdc']
    assert (first.get('cut', 'not counted'), first['disks'], first['rows']) == (1, 3, 3)
    estate.clock.advance(15 * 60)
    second = _pass(estate, settings=ON)
    assert read()[3:] == ['/dev/sdd', '/dev/sde', '/dev/sdf'] and second['cut'] == 1
    estate.clock.advance(15 * 60)
    third = _pass(estate, settings=ON)
    assert read()[6:] == ['/dev/sda', '/dev/sdb', '/dev/sdc'] and third['cut'] == 1
    # a node that is not asked any more leaves its place in the cursor
    estate.use()
    estate.clock.advance(15 * 60)
    assert _pass(estate, settings=ON)['nodes'] == 0 and _mod()._cursor == {}


def test_a_node_read_that_took_too_long_keeps_what_it_read_and_leaves_the_rest(estate):
    """The deadline of a node read ends it however slowly an answer comes in: what was read
    is kept, the rest is for the next pass."""
    read = getattr(_mod(), '_read_node', None)
    assert read and 'cursor' in inspect.signature(read).parameters, 'a node read knows no cursor yet'
    assert _mod()._Timeout is not None, 'gevent has no Timeout'
    lab = Pve('Lab', {'pve1': 'online'}, clock=estate.clock)
    lab.disks['pve1'] = [_disk(f'/dev/sd{c}') for c in 'abc']
    for entry in lab.disks['pve1']:
        lab.smart[('pve1', entry['devpath'])] = ATA
    real, held = lab.get_node_disk_smart, []

    def slow(node, disk, **kw):
        if disk == '/dev/sdb' and not held:
            held.append(disk)
            raise _mod()._Timeout()
        return real(node, disk, **kw)
    lab.get_node_disk_smart = slow
    got = read(lab, 'pve1', T0)
    assert (got['reads'], [r[0] for r in got['rows']], got['cut'], got['next']) == (1, ['serial:ssda'], True, 1)
    assert read(lab, 'pve1', T0, got['next'])['cut'] is False, 'the hold of the first read is still there'


def test_a_node_read_ends_at_its_deadline_even_while_an_answer_is_still_coming(estate, monkeypatch):
    """With the deadline itself, in a thread of its own as the collector runs: a read that
    takes as long as it wants ends LIST_WAIT + NODE_BUDGET + REQUEST_MAX seconds after the
    node read began. Here the list took most of that time, so the deadline of the node and
    not the read's own cuts the first disk, and that disk is the first of the next pass."""
    mod = _mod()
    names = ('LIST_WAIT', 'NODE_BUDGET', 'REQUEST_MAX')
    assert all(getattr(mod, name, None) is not None for name in names), 'a node read has no deadline of its own'
    for name in names:
        monkeypatch.setattr(mod, name, 0.5)
    lab = Pve('Lab', {'pve1': 'online'})
    lab.disks['pve1'] = [_disk('/dev/sda'), _disk('/dev/sdb')]
    real_list = lab.get_node_disks
    lab.get_node_disks = lambda node, **kw: time.sleep(1.2) or real_list(node, **kw)
    lab.get_node_disk_smart = lambda node, disk, **kw: time.sleep(5) or ATA
    out = {}

    def run():
        began = time.monotonic()
        got = mod._read_node(lab, 'pve1', T0)
        out.update(seconds=time.monotonic() - began, **{k: got[k] for k in ('reads', 'cut', 'next')})
    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(8)
    assert not worker.is_alive(), 'the node read ran on past its deadline'
    assert out['seconds'] < 3 and (out['reads'], out['cut'], out['next']) == (0, True, 0), out


def test_a_disk_whose_answer_never_ends_does_not_keep_the_disks_behind_it_from_their_turn(estate, monkeypatch):
    """One SMART read has REQUEST_MAX seconds of its own. A disk whose answer trickles on
    past them is passed over, the disks behind it are read in the same pass, and it has its
    turn again when the order comes round. Cut by the deadline of the node only, it stayed
    the first of every pass and the disks behind it were never read."""
    mod = _mod()
    monkeypatch.setattr(mod, 'LIST_WAIT', 0.3)
    monkeypatch.setattr(mod, 'REQUEST_MAX', 0.3)
    monkeypatch.setattr(mod, 'NODE_BUDGET', 2)
    lab = Pve('Lab', {'pve1': 'online'})
    lab.disks['pve1'] = [_disk('/dev/sda'), _disk('/dev/sdb')]
    lab.smart[('pve1', '/dev/sdb')] = ATA
    real = lab.get_node_disk_smart

    def trickles(node, disk, **kw):
        if disk == '/dev/sda':
            time.sleep(5)
        return real(node, disk, **kw)
    lab.get_node_disk_smart = trickles
    out = {}

    def run():
        began = time.monotonic()
        got = mod._read_node(lab, 'pve1', T0)
        out.update(seconds=time.monotonic() - began, rows=[r[0] for r in got['rows']],
                   **{k: got[k] for k in ('reads', 'cut', 'next')})
    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(8)
    assert not worker.is_alive(), 'the node read ran on past its deadline'
    assert out['rows'] == ['serial:ssdb'], out
    assert (out['reads'], out['cut'], out['next']) == (2, False, 0), out
    assert out['seconds'] < 1.5, out


def test_a_node_that_waited_for_its_place_asks_for_no_list_once_the_switch_is_off(estate, db, monkeypatch):
    """The reads of a pass wait for one of the FANOUT places. Switched off while a node
    waited, it sends not even its list when its place comes, and where its disks stood is
    kept for the next pass."""
    mod = estate.mod
    monkeypatch.setattr(mod, 'FANOUT', 1)
    db.save_server_settings({'smart_history_enabled': True})
    lab = Pve('Lab', {'pve1': 'online', 'pve2': 'online'}, clock=estate.clock)
    for node in ('pve1', 'pve2'):
        lab.disks[node] = [_disk('/dev/sda')]
        lab.smart[(node, '/dev/sda')] = ATA
    mod._cursor[('lab', 'pve2')] = 0
    real = lab.get_node_disk_smart

    def switched_off(node, disk, **kw):
        got = real(node, disk, **kw)
        mod.save('smart_history_enabled', False)      # an admin turned it off
        return got
    lab.get_node_disk_smart = switched_off
    estate.use(lab=lab)
    summary = _pass(estate)
    assert ('disks', 'pve2') not in lab.reads, lab.reads
    assert lab.reads == [('disks', 'pve1'), ('smart', 'pve1', '/dev/sda')]
    assert (summary['disks'], summary['no_list']) == (1, 0), summary
    assert mod._cursor.get(('lab', 'pve2')) == 0


def test_a_node_read_told_to_stop_before_its_list_reads_nothing():
    lab = Pve('Lab', {'pve1': 'online'})
    lab.disks['pve1'] = [_disk('/dev/sda')]
    assert _mod()._read_node(lab, 'pve1', T0, going=lambda: False) is None
    assert lab.reads == []


def test_a_node_whose_list_is_not_read_is_counted_and_said(estate, caplog):
    lab = Pve('Lab', {'pve1': 'online', 'pve2': 'online'}, clock=estate.clock)
    lab.disks['pve2'] = [_disk('/dev/sda')]
    lab.smart[('pve2', '/dev/sda')] = ATA

    def lists(node, **kw):
        return None if node == 'pve1' else [dict(e) for e in lab.disks.get(node, [])]
    lab.get_node_disks = lists
    estate.use(lab=lab)
    caplog.set_level(logging.INFO, logger='pegaprox.background.smart_history')
    summary = _pass(estate, settings=ON)
    assert (summary['nodes'], summary.get('no_list', 'not counted'), summary['rows']) == (2, 1, 1)
    assert '1 node(s) without a list' in caplog.text


def test_no_more_than_nodes_max_nodes_of_a_cluster_are_read_and_the_rest_are_counted(estate):
    mod = _mod()
    assert getattr(mod, 'NODES_MAX', None) and getattr(mod, 'NODE_MAX', None), 'a cluster lends every node it has to a pass'
    lab = Pve('Lab', {f'pve{i:03}': 'online' for i in range(mod.NODES_MAX + 5)})
    lab.nodes['n' * (mod.NODE_MAX + 1)] = {'status': 'online'}
    for node in lab.nodes:
        lab.disks[node] = [_disk('/dev/sda')]
        lab.smart[(node, '/dev/sda')] = ATA
    estate.use(lab=lab)
    summary = _pass(estate, settings=ON)
    wanted = sorted(n for n in lab.nodes if len(n) <= mod.NODE_MAX)[:mod.NODES_MAX]
    assert (summary['nodes'], summary['nodes_cut']) == (mod.NODES_MAX, 5)
    assert [r[1] for r in lab.reads if r[0] == 'disks'] == wanted


def test_a_pass_that_loses_the_active_role_on_the_way_reads_one_disk_more_and_stores_nothing(estate, db, monkeypatch):
    estate.mod
    lab = Pve('Lab', {'pve1': 'online', 'pve2': 'online'}, clock=estate.clock)
    for node in ('pve1', 'pve2'):
        lab.disks[node] = [_disk('/dev/sda'), _disk('/dev/sdb')]
        lab.smart[(node, '/dev/sda')] = lab.smart[(node, '/dev/sdb')] = ATA
    estate.use(lab=lab)
    state = {'active': True}
    real = lab.get_node_disk_smart

    def deposed(node, disk, **kw):
        state['active'] = False          # the lease went elsewhere while this read was under way
        return real(node, disk, **kw)
    lab.get_node_disk_smart = deposed
    monkeypatch.setattr(ha, 'is_active', lambda: state['active'])
    summary = _pass(estate, settings=ON)
    assert [r[:3] for r in lab.reads if r[0] == 'smart'] == [('smart', 'pve1', '/dev/sda')]
    assert (summary['disks'], summary['rows']) == (1, 0)
    assert _history(db)('lab', 'pve1', 'serial:ssda', 0) == []


def test_the_interval_is_counted_on_a_clock_that_does_not_jump(estate, monkeypatch):
    tick = _ticker(estate, monkeypatch)
    _one_disk(estate)
    assert tick(settings=LOOK)['rows'] == 1
    # the wall clock jumps ahead an hour: not one look the sooner
    estate.clock.wall += 3600
    assert tick(settings=LOOK) is None
    estate.clock.mono += 15 * 60
    assert tick(settings=LOOK)['rows'] == 1
    # and the wall clock falling back holds nothing up
    estate.clock.wall -= 3 * 3600
    estate.clock.mono += 15 * 60
    assert tick(settings=LOOK)['rows'] == 1


class _Response:
    """What requests hands back with stream=True: chunks, and a close()."""
    status_code = 200

    def __init__(self, chunks):
        self.chunks, self.closed = list(chunks), False

    def iter_content(self, size):
        yield from self.chunks

    def close(self):
        self.closed = True


def test_the_manager_reads_an_answer_up_to_a_cap_and_no_further(caplog):
    """With max_bytes an answer is read streamed and cut off past the cap: a node that
    answers with gigabytes is none, not a memory full of bytes. The request is that of the
    collector: it goes out directly, so it is no sample of what the latency of a cluster's
    API is shown from, and it does not say that the cluster is connected. Without the cap
    all is as before, and with quiet a failed call is no error line in the log."""
    from pegaprox.core.manager import PegaProxManager
    assert getattr(PegaProxManager, '_json_within', None), 'the manager has no read up to a cap'
    stub = types.SimpleNamespace(is_connected=True, host='pve1', api_port=8006, api_timeout=15,
                                 logger=logging.getLogger('t-1132'))
    stub._json_within = types.MethodType(PegaProxManager._json_within, stub)
    booked, sent, queue = [], [], []

    def get(url, **kw):
        sent.append((url, kw))
        answer = queue.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer
    stub._create_session = lambda: types.SimpleNamespace(get=get)
    stub._api_get = lambda url, **kw: booked.append(kw) or get(url, **kw)
    caplog.set_level(logging.DEBUG, logger='t-1132')
    base = 'https://pve1:8006/api2/json/nodes/pve1/disks/'

    small = _Response([b'{"data": [{"devpath": "/dev/sda"}]}'])
    queue[:] = [small]
    assert PegaProxManager.get_node_disks(stub, 'pve1', max_bytes=1000, quiet=True) == [{'devpath': '/dev/sda'}]
    assert small.closed, 'a read answer lets its connection go'
    assert booked == [], 'a read of the collector went through the bookkeeping of _api_get'
    assert sent == [(base + 'list', {'timeout': 15, 'stream': True})], sent
    # skipsmart: Proxmox VE lists the disks without running smartctl on each of them
    queue[:] = [_Response([b'{"data": []}'])]
    assert PegaProxManager.get_node_disks(stub, 'pve1', max_bytes=1000, quiet=True, skipsmart=True) == []
    assert sent[-1] == (base + 'list', {'timeout': 15, 'stream': True, 'params': {'skipsmart': 1}}), sent[-1]

    class Big(_Response):
        def iter_content(self, size):
            for n, chunk in enumerate(self.chunks):
                reads.append(n)
                yield chunk
    reads = []
    big = Big([b'{"data": ', b'x' * 10, b'y"]}'])
    queue[:] = [big]
    assert PegaProxManager.get_node_disks(stub, 'pve1', max_bytes=12, quiet=True) == []
    assert reads == [0, 1], 'the answer was read on past the cap'
    assert big.closed, 'the connection of a cut answer stays open'

    class Refused(_Response):
        status_code = 501
    refused = Refused([])
    queue[:] = [refused]
    assert PegaProxManager.get_node_disks(stub, 'pve1', max_bytes=1000, quiet=True) == []
    assert refused.closed, 'an answer nobody reads holds its connection until closed'
    # an answer that breaks off in the middle of coming in is none too, and lets its connection go
    class Cut(_Response):
        def iter_content(self, size):
            yield b'{"data": '
            raise ConnectionError('the answer broke off')
    cut = Cut([])
    queue[:] = [cut]
    assert PegaProxManager.get_node_disks(stub, 'pve1', max_bytes=1000, quiet=True) == []
    assert cut.closed, 'an answer that broke off keeps its connection'
    # what is no JSON object is none, and a failed call is one debug line with quiet
    for chunks in ([b'<html>'], [b'[]'], [b'"x"'], [b''], [b'{"data": 5}'], [b'{"data": [5]}']):
        queue[:] = [_Response(chunks)]
        assert PegaProxManager.get_node_disk_smart(stub, 'pve1', '/dev/sda', max_bytes=1000, quiet=True) == {}, chunks
        queue[:] = [_Response(chunks)]
        assert PegaProxManager.get_node_disks(stub, 'pve1', max_bytes=1000, quiet=True) == [], chunks
    queue[:] = [ConnectionError('node gone')]
    assert PegaProxManager.get_node_disk_smart(stub, 'pve1', '/dev/sda', max_bytes=1000, quiet=True) == {}
    queue[:] = [ConnectionError('node gone')]
    assert PegaProxManager.get_node_disks(stub, 'pve1', max_bytes=1000, quiet=True) == []
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR], [r.getMessage() for r in caplog.records]
    queue[:] = [ConnectionError('node gone')]
    assert PegaProxManager.get_node_disks(stub, 'pve1', max_bytes=1000) == []
    assert [r.levelno for r in caplog.records][-1] == logging.ERROR, 'without quiet a failed call is an error line'

    smart = _Response([b'{"data": {"type": "ata", "health": "PASSED"}}'])
    queue[:] = [smart]
    got = PegaProxManager.get_node_disk_smart(stub, 'pve1', '/dev/sda', max_bytes=1000, quiet=True)
    assert got == {'type': 'ata', 'health': 'PASSED'} and smart.closed
    assert sent[-1] == (base + 'smart', {'params': {'disk': '/dev/sda'}, 'timeout': 15, 'stream': True}), sent[-1]
    queue[:] = [Big([b'x' * 20, b'y'])]
    assert PegaProxManager.get_node_disk_smart(stub, 'pve1', '/dev/sda', max_bytes=10, quiet=True) == {}

    class Whole(_Response):
        def json(self):
            return {'data': [{'devpath': '/dev/sdb'}]}
    queue[:] = [Whole([])]
    assert PegaProxManager.get_node_disks(stub, 'pve1') == [{'devpath': '/dev/sdb'}]
    assert booked == [{}] and sent[-1] == (base + 'list', {}), 'a caller without a cap has its answer read as before'
    queue[:] = [Whole([])]
    assert PegaProxManager.get_node_disk_smart(stub, 'pve1', '/dev/sda') == [{'devpath': '/dev/sdb'}]
    assert sent[-1] == (base + 'smart', {'params': {'disk': '/dev/sda'}}), sent[-1]


# --- what the review missed in tests -------------------------------------------------------

def test_the_sizes_of_the_collector_are_the_ones_of_its_design():
    mod = _mod()
    names = ('FANOUT', 'DISK_MAX', 'NODE_BUDGET', 'NODES_MAX', 'NODE_MAX', 'RAW_HOURS', 'THIN_SLICE',
             'RETENTION_SLICE', 'RETENTION_DAYS', 'INTERVAL_DEFAULT', 'INTERVAL_MIN', 'INTERVAL_MAX', 'TICK',
             'REQUEST_MAX', 'LIST_WAIT', 'HEALTH_MAX', 'KEY_MAX', 'PATH_MAX', 'TEXT_MAX', 'LIST_MAX', 'SMART_MAX')
    sized = {name: getattr(mod, name, None) for name in names}
    assert all(value is not None for value in sized.values()), sorted(k for k, v in sized.items() if v is None)
    assert (sized['FANOUT'], sized['DISK_MAX'], sized['NODE_BUDGET'], sized['NODES_MAX'], sized['NODE_MAX']) == (8, 48, 45, 64, 63)
    assert (sized['RAW_HOURS'], sized['THIN_SLICE'], sized['RETENTION_SLICE'], sized['RETENTION_DAYS']) == (24, 900, 3600, 30)
    assert (sized['INTERVAL_DEFAULT'], sized['INTERVAL_MIN'], sized['INTERVAL_MAX'], sized['TICK']) == (15, 5, 120, 30)
    assert (sized['REQUEST_MAX'], sized['LIST_WAIT'], sized['HEALTH_MAX'], sized['KEY_MAX'], sized['PATH_MAX']) == (15, 15, 40, 255, 255)
    assert 16 <= sized['TEXT_MAX'] <= 64 and sized['LIST_MAX'] <= 4 << 20 and sized['SMART_MAX'] <= 1 << 20


def test_no_more_than_fanout_nodes_are_read_at_once(estate, db):
    """Twenty nodes whose answers take a moment: eight reads at once, as every fan-out of
    PegaProx, not twenty."""
    import gevent
    mod = _mod()
    lab = Pve('Lab', {f'pve{i:02}': 'online' for i in range(20)}, clock=estate.clock)
    for node in lab.nodes:
        lab.disks[node] = [_disk('/dev/sda')]
        lab.smart[(node, '/dev/sda')] = ATA
    state, real = {'going': 0, 'most': 0}, lab.get_node_disk_smart

    def read(node, disk, **kw):
        state['going'] += 1
        state['most'] = max(state['most'], state['going'])
        gevent.sleep(0.01)          # an answer takes a moment, and the others are read meanwhile
        state['going'] -= 1
        return real(node, disk, **kw)
    lab.get_node_disk_smart = read
    estate.use(lab=lab)
    summary = _pass(estate, settings=ON)
    assert (summary['nodes'], summary['disks'], summary['rows']) == (20, 20, 20)
    assert (state['most'], state['going']) == (mod.FANOUT, 0), state


def test_a_pass_longer_than_the_interval_is_followed_by_the_next_after_the_interval(estate, monkeypatch):
    """The interval counts from the end of a pass: one that ran seven minutes is not
    followed by the next in the same breath."""
    tick = _ticker(estate, monkeypatch)
    _one_disk(estate)
    real = estate.mod.collect_pass

    def long_pass(**kw):
        got = real(**kw)
        estate.clock.advance(7 * 60)       # this pass took seven minutes
        return got
    monkeypatch.setattr(estate.mod, 'collect_pass', long_pass)
    every_five = dict(ON, smart_history_interval=5)
    first = tick(settings=every_five)
    assert first and first['rows'] == 1
    estate.clock.advance(4 * 60)
    assert tick(settings=every_five) is None, 'the next pass came before five minutes passed since the last one ended'
    estate.clock.advance(60)
    again = tick(settings=every_five)
    assert again and again['rows'] == 1


def test_the_collector_asks_a_cluster_for_two_reads_and_nothing_else(estate, db):
    """The collector holds a manager to two reads, the list of the disks and SMART, and
    touches nothing else of it: it never logs in, reconnects or writes."""
    asked = []

    class Strict:
        cluster_type = 'proxmox'
        config = types.SimpleNamespace(name='Strict')
        is_connected = True
        nodes = {'pve1': {'status': 'online'}}

        def __getattr__(self, name):
            asked.append(name)
            raise AssertionError(f'the collector asked the manager for {name}')

        def get_node_disks(self, node, **kw):
            asked.append(('disks', node))
            return [_disk('/dev/sda')]

        def get_node_disk_smart(self, node, disk, **kw):
            asked.append(('smart', node, disk))
            return ATA
    estate.use(strict=Strict())
    summary = _pass(estate, settings=ON)
    assert (summary['disks'], summary['rows']) == (1, 1)
    assert asked == [('disks', 'pve1'), ('smart', 'pve1', '/dev/sda')], asked


def test_a_cluster_that_loses_its_session_on_the_way_is_not_logged_in_again(estate, db):
    """After the first read another loop marks the cluster disconnected: the node read
    stops there, for the next read would log in again, and what was read is kept. Connected
    once more, the node goes on where it stopped, round to the first again."""
    lab = Pve('Lab', {'pve1': 'online'}, clock=estate.clock)
    lab.disks['pve1'] = [_disk(f'/dev/sd{c}') for c in 'abc']
    for entry in lab.disks['pve1']:
        lab.smart[('pve1', entry['devpath'])] = ATA
    real = lab.get_node_disk_smart

    def lost(node, disk, **kw):
        got = real(node, disk, **kw)
        lab.is_connected = False          # another loop found the session gone
        return got
    lab.get_node_disk_smart = lost
    estate.use(lab=lab)
    summary = _pass(estate, settings=ON)
    assert [r for r in lab.reads if r[0] == 'smart'] == [('smart', 'pve1', '/dev/sda')]
    assert (summary['disks'], summary['rows'], summary['cut']) == (1, 1, 1)
    assert len(_history(db)('lab', 'pve1', 'serial:ssda', 0)) == 1
    lab.get_node_disk_smart = real
    lab.is_connected = True
    estate.clock.advance(15 * 60)
    summary = _pass(estate, settings=ON)
    assert [r[2] for r in lab.reads if r[0] == 'smart'][1:] == ['/dev/sdb', '/dev/sdc', '/dev/sda'] and summary['cut'] == 0
    # gone round: the next pass starts at the top again
    estate.clock.advance(15 * 60)
    _pass(estate, settings=ON)
    assert [r[2] for r in lab.reads if r[0] == 'smart'][4:] == ['/dev/sda', '/dev/sdb', '/dev/sdc']


# --- what the second security audit found ---------------------------------------------------

def test_a_pass_stops_reading_once_the_switch_is_off(estate, db):
    """The switch exists because a read can wake a disk. Switched off while a pass is under
    way, the pass reads no disk more, however long it could have gone on."""
    db.save_server_settings({'smart_history_enabled': True})
    lab = Pve('Lab', {'pve1': 'online'}, clock=estate.clock)
    lab.disks['pve1'] = [_disk(f'/dev/sd{c}') for c in 'abc']
    for entry in lab.disks['pve1']:
        lab.smart[('pve1', entry['devpath'])] = ATA
    real = lab.get_node_disk_smart

    def switched_off(node, disk, **kw):
        got = real(node, disk, **kw)
        estate.mod.save('smart_history_enabled', False)      # an admin turned it off
        return got
    lab.get_node_disk_smart = switched_off
    estate.use(lab=lab)
    summary = _pass(estate)                # the stored settings count, as in the loop
    assert (summary['disks'], summary['rows'], summary.get('cut')) == (1, 1, 1)
    # a next pass reads nothing
    estate.clock.advance(15 * 60)
    assert _pass(estate) == dict(EMPTY, skipped='disabled')


def test_the_reads_of_a_pass_read_no_settings_before_each_disk(estate, db, monkeypatch):
    """Before every disk a node read looks whether the switch is still on. It looks at the
    switch the pass read at its start, which a save turns over (smart_history.save): reading
    the settings there was a load of all of them before every disk, and a database
    connection of its own in every node greenlet. The pass reads them once."""
    db.save_server_settings({'smart_history_enabled': True})
    lab = Pve('Lab', {'pve1': 'online', 'pve2': 'online'}, clock=estate.clock)
    for node in lab.nodes:
        lab.disks[node] = [_disk(f'/dev/sd{c}') for c in 'abcdef']
        for entry in lab.disks[node]:
            lab.smart[(node, entry['devpath'])] = ATA
    estate.use(lab=lab)
    mod, loads = estate.mod, []
    real = mod._settings
    monkeypatch.setattr(mod, '_settings', lambda: loads.append(1) or real())
    summary = _pass(estate)
    assert (summary['disks'], summary['rows']) == (12, 12)
    assert len(loads) == 1, f'the settings were read {len(loads)} times in a pass of 12 disks'
    assert mod._held['on'] is True


def test_a_cluster_removed_on_the_way_of_a_pass_is_not_read_on_and_stores_nothing(estate, db, caplog):
    """The cluster goes while its node is being read: its ticket died with it. No disk more
    is asked of it, and what the one read under way gave is not stored under the id."""
    lab = Pve('Lab', {'pve1': 'online'}, clock=estate.clock)
    lab.disks['pve1'] = [_disk(f'/dev/sd{c}') for c in 'abc']
    for entry in lab.disks['pve1']:
        lab.smart[('pve1', entry['devpath'])] = ATA
    real = lab.get_node_disk_smart

    def removed(node, disk, **kw):
        got = real(node, disk, **kw)
        estate.clusters.clear()            # the cluster left PegaProx on the way
        return got
    lab.get_node_disk_smart = removed
    estate.use(lab=lab)
    estate.mod._cursor[('lab', 'pve1')] = 1       # the pass before left disks for this node
    caplog.set_level(logging.WARNING, logger='pegaprox.background.smart_history')
    summary = _pass(estate, settings=ON)
    assert 'the cluster of 1 node(s) changed on the way' in caplog.text, caplog.text
    assert (summary['disks'], summary.get('cut')) == (1, 0), 'a removed cluster has no next pass to cut for'
    assert summary['rows'] == 0 and _history(db)('lab', 'pve1', 'serial:ssda', 0) == []
    assert _mod()._cursor == {}, 'where the node stopped stayed behind for a cluster that is gone'


def test_a_lone_surrogate_in_a_name_costs_no_batch(estate, db):
    """JSON may carry a lone surrogate, and SQLite refuses the row it is in. The collector
    washes it out of every name it stores, so one odd string costs neither the batch of a
    node nor a line with a made-up name in the log."""
    lone = '\ud800'
    lab = Pve('Lab', {'pve1': 'online'}, clock=estate.clock)
    lab.disks['pve1'] = [_disk('/dev/sda', serial=lone + 'x'), _disk('/dev/sdb', by_id_link='/dev/disk/by-id/a' + lone),
                         _disk('/dev/sdc' + lone, serial='sdc')]
    for entry in lab.disks['pve1']:
        lab.smart[('pve1', entry['devpath'].replace(lone, '\ufffd'))] = dict(ATA, health='PASSED ' + lone)
    estate.use(lab=lab)
    summary = _pass(estate, settings=ON)
    assert (summary['disks'], summary['rows']) == (3, 3)
    assert [r['health'] for r in _history(db)('lab', 'pve1', 'serial:\ufffdx', 0)] == ['PASSED \ufffd']
    assert len(_history(db)('lab', 'pve1', '/dev/disk/by-id/a\ufffd', 0)) == 1
    assert db.smart_history_disk_of('lab', 'pve1', disk='serial:sdc') == ('serial:sdc', '/dev/sdc\ufffd')


def test_a_node_name_that_wants_a_line_of_its_own_makes_none(estate, db, monkeypatch, caplog):
    """The name of a node is what its cluster says, 63 characters at most, a line break
    among them. A log line writes it the way Python writes a string, so it forges no second
    line."""
    node = 'pve1\n[smart-history] 1 cluster(s), 1 node(s), 500 disk(s) read'
    lab = Pve('Lab', {node: 'online'}, clock=estate.clock)
    lab.disks[node] = [_disk('/dev/sda')]
    lab.smart[(node, '/dev/sda')] = ATA
    estate.use(lab=lab)

    def refuse(*args, **kw):
        raise RuntimeError('disk full')
    monkeypatch.setattr(db, 'add_smart_samples', refuse)
    caplog.set_level(logging.WARNING, logger='pegaprox.background.smart_history')
    assert _pass(estate, settings=ON)['rows'] == 0
    lines = caplog.text.splitlines()
    assert len(lines) == 1 and repr(node) in lines[0], caplog.text


def test_a_cluster_lends_at_most_cluster_disks_max_disks_to_a_pass(estate):
    """Sixty-four nodes with twelve disks each would be 768 samples a pass for one cluster.
    Each node reads its share of CLUSTER_DISKS_MAX, and the rest of its disks next pass."""
    mod = _mod()
    assert getattr(mod, 'CLUSTER_DISKS_MAX', None), 'a cluster lends every disk it has to a pass'
    assert mod.CLUSTER_DISKS_MAX <= mod.NODES_MAX * mod.DISK_MAX // 4
    lab = Pve('Lab', {f'pve{i:02}': 'online' for i in range(mod.NODES_MAX)}, clock=estate.clock)
    for node in lab.nodes:
        lab.disks[node] = [_disk('/dev/sd' + c) for c in 'abcdefghijkl']
        for entry in lab.disks[node]:
            lab.smart[(node, entry['devpath'])] = ATA
    estate.use(lab=lab)

    def read():
        return [r[1:] for r in lab.reads if r[0] == 'smart']
    first = _pass(estate, settings=ON)
    assert (first['disks'], first['cut']) == (mod.CLUSTER_DISKS_MAX, mod.NODES_MAX)
    assert len(set(read())) == mod.CLUSTER_DISKS_MAX
    # every disk has its turn: the next pass reads on where each node stopped, round to the
    # first, so the last four disks of a node come in it
    estate.clock.advance(15 * 60)
    second = _pass(estate, settings=ON)
    assert (second['disks'], second['cut']) == (mod.CLUSTER_DISKS_MAX, mod.NODES_MAX)
    assert len(set(read())) == mod.NODES_MAX * 12
    assert [disk for node, disk in read() if node == 'pve00'][8:] == ['/dev/sd' + c for c in 'ijklabcd']


def test_every_wave_of_slow_nodes_is_taken_before_the_pass_ends(estate, monkeypatch):
    """Forty-one nodes that never answer their list: every read ends at its own deadline,
    a whole wave in one instant. The pass waits for the last wave too. A wait through
    joinall with a timeout came back after the fourth wave, and its reads went on."""
    import gevent
    mod = estate.mod
    for name in ('LIST_WAIT', 'NODE_BUDGET', 'REQUEST_MAX'):
        monkeypatch.setattr(mod, name, 0.3, raising=False)
    nodes = {f'pve{i:02}': 'online' for i in range(41)}
    lab = Pve('Lab', nodes, clock=estate.clock)
    real_mono = time.monotonic
    monkeypatch.setattr(mod, '_mono', real_mono)

    def hanging(node, **kw):
        gevent.sleep(30)                  # the node never answers: the deadline of its read cuts it
    lab.get_node_disks = hanging
    estate.use(lab=lab)
    began = real_mono()
    summary = _pass(estate, settings=ON)
    assert (summary['nodes'], summary.get('no_list'), summary.get('given_up')) == (41, 41, 0), summary
    assert real_mono() - began >= 5.4 - 0.05, 'the pass did not wait for the sixth wave'


def test_a_read_given_up_reads_no_disk_more(estate, monkeypatch):
    """The pass ran out of time while a node was being read: the disk under way is the last
    it is asked for, the node is counted as given up, and what it read is not stored."""
    import gevent
    mod = estate.mod
    lab = Pve('Lab', {'pve1': 'online'}, clock=estate.clock)
    lab.disks['pve1'] = [_disk(f'/dev/sd{c}') for c in 'abc']
    for entry in lab.disks['pve1']:
        lab.smart[('pve1', entry['devpath'])] = ATA
    real = lab.get_node_disk_smart

    def slow(node, disk, **kw):
        gevent.sleep(0.05)
        return real(node, disk, **kw)
    lab.get_node_disk_smart = slow
    estate.use(lab=lab)
    monkeypatch.setattr(mod, '_mono', time.monotonic)
    monkeypatch.setattr(mod, '_pass_deadline', lambda nodes: 0.02, raising=False)   # the pass has no time left
    summary = _pass(estate, settings=ON)
    assert (summary.get('given_up'), summary['rows']) == (1, 0), summary
    gevent.sleep(0.3)                    # long enough for a read that went on
    assert [r[2] for r in lab.reads if r[0] == 'smart'] == ['/dev/sda'], 'the read went on after the pass gave the node up'


def test_the_percent_of_life_left_is_kept_only_from_0_to_100():
    """A disk says its wear as it wants: a number beside 0 to 100 is no percent of life
    left, and the later alerts must not read one into it. A worn disk past its rating is 0:
    Proxmox VE writes 100 minus the percent used, which goes below 0 there."""
    parse = _parse()
    for value in (0, 100, 50, '97'):
        assert parse(_worn(('Wear_Leveling_Count', value)), 'ssd')['wearout'] == int(value), value
    for value in (101, 200, 253, 1e300, True, 'x'):
        assert parse(_worn(('Wear_Leveling_Count', value)), 'ssd')['wearout'] is None, value
    for said, left in ((-5, 0), (-0.5, 0), (0, 0), (100, 100), (101, None), ('x', None), (True, None)):
        assert parse(dict(NVME_TEXT, wearout=said, text='Power On Hours: 5\n'))['wearout'] == left, said
