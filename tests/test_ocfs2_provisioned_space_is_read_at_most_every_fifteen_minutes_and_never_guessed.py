"""The provisioned space of an OCFS2 datastore (core/ocfs2_provision.py): what the disks on it are
promised against what it has, from the content list Proxmox VE gives of each storage on its mount.

  * every volume of content images or rootdir counts once, whichever storage on the mount lists
    it: disks attached or not, templates, saved VM states, container volumes; ISO images and
    backups do not. A volume listed without its size or used leaves that sum unknown, never 0
  * the list is read in the status look at most every EVERY_S per datastore, through the nodes
    the disk scan asks, and a look adds the figures up from the very list that scan read
  * a read that fails keeps the last figures, marked stale, until they are KEEP_S old; then they
    are unknown. So are those of a datastore with a disabled storage on it, or none at all
  * the warning overcommit_high comes only above a datastore's own overcommit_warn, and while
    that is set, figures that are not known make the look unknown (not while PegaProx holds the
    datastore offline); the status and the public view carry the figures, none past KEEP_S

MK Dec 2026
"""
import threading

import pytest

import _ocfs2_node as N
from _ocfs2_pve import CID, GUEST, Logins, Pve, health_answers, seed_domain
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_eval as E, ocfs2_probe, ocfs2_provision as P
from pegaprox.globals import cluster_managers

GIB = 1024 ** 3
NOW = 1_800_000_000.0
PROBES = N.domain(full=False)
DATA = '/nodes/node1/storage/ocfsdata/content'
CHAIN = '/nodes/node1/storage/ocfschain/content'


def vol(volid, size, used, vmid=None, content='images', fmt='qcow2'):
    out = {'volid': volid, 'content': content, 'format': fmt}
    if size is not None:
        out['size'] = size * GIB
    if used is not None:
        out['used'] = used * GIB
    if vmid is not None:
        out['vmid'] = vmid
    return out


LISTS = {
    DATA: [vol('ocfsdata:101/vm-101-disk-0.qcow2', 32, 10, 101),
           # a template's disk, a saved VM state, a disk no drive names, a container volume
           vol('ocfsdata:900/base-900-disk-0.qcow2', 20, 5, 900),
           vol('ocfsdata:102/vm-102-state-before.raw', 8, 8, 102, fmt='raw'),
           vol('ocfsdata:103/vm-103-disk-1.raw', 50, 50, 103, fmt='raw'),
           vol('ocfsdata:104/subvol-104-disk-0.raw', 16, 2, 104, content='rootdir', fmt='raw'),
           # what is no disk of a guest
           vol('ocfsdata:iso/debian.iso', 1, 1, content='iso', fmt='iso'),
           vol('ocfsdata:backup/vzdump-qemu-101.vma.zst', 3, 3, 101, content='backup', fmt='vma.zst'),
           {'content': 'images', 'size': GIB, 'used': GIB}],
    CHAIN: [vol('ocfschain:105/vm-105-disk-0.qcow2', 64, 1, 105)],
}


class Lists:
    """look.cluster_list: answers from a dict (a missing path is a failed read), every ask kept."""

    def __init__(self, data=None):
        self.data = dict(LISTS if data is None else data)
        self.asked = []

    def __call__(self, path):
        self.asked.append(path)
        got = self.data.get(path)
        return [dict(v) for v in got] if got is not None else None


def store(**kw):
    return dict(N.DOMAIN['datastores'][0], **kw)


def look(lists, *, carry=None, now=NOW, managed=True, warn=None, storages=None, probes=None, datastores=None):
    storages = N.STORAGES if storages is None else storages
    domain = dict(N.DOMAIN, managed=managed, datastores=datastores or [store(overcommit_warn=warn)])
    lk = E.Look(domain, PROBES if probes is None else probes, storages=storages or None, lists=lists, now=now,
                carry=None if carry is None else {P.KEY: carry})
    lk.on_mounts = E.storages_on_mounts(storages, ['/mnt/pve/ocfsdata']) if storages else {}
    return lk


def run(lists, **kw):
    its, unknown, view, carry = P.items(look(lists, **kw))
    return its, unknown, view['ocfsdata'], carry


# --- what counts --------------------------------------------------------------------------------

def test_every_disk_and_container_volume_counts_once_and_nothing_else_does():
    lists = Lists()
    its, unknown, v, carry = run(lists)
    assert (its, unknown) == ([], [])
    # 32 + 20 + 8 + 50 + 16 on the datastore's own storage, 64 on the one below its mount
    assert v['provisioned_bytes'] == 190 * GIB and v['allocated_bytes'] == 76 * GIB and v['volume_count'] == 6
    # over the size df gives (100 GiB): overcommitted
    assert v['provisioned_pct'] == 190.0 and P._capacity(look(lists), store()) == 100 * GIB
    assert (v['provisioned_at'], v['provisioned_stale'], v['provisioned_why']) == (NOW, False, None)
    assert sorted(lists.asked) == sorted([DATA, CHAIN])
    rows = carry['ocfsdata']['rows']
    assert [r['volid'] for r in rows] == [
        'ocfsdata:103/vm-103-disk-1.raw', 'ocfsdata:101/vm-101-disk-0.qcow2', 'ocfsdata:102/vm-102-state-before.raw',
        'ocfsdata:900/base-900-disk-0.qcow2', 'ocfsdata:104/subvol-104-disk-0.raw', 'ocfschain:105/vm-105-disk-0.qcow2']
    assert rows[0] == {'vmid': 103, 'volid': 'ocfsdata:103/vm-103-disk-1.raw', 'format': 'raw',
                       'size_bytes': 50 * GIB, 'allocated_bytes': 50 * GIB}


def test_two_storages_on_one_path_list_the_same_files_once():
    twin = {'storage': 'ocfstwin', 'type': 'dir', 'path': '/mnt/pve/ocfsdata/', 'content': 'images', 'shared': 1,
            'is_mountpoint': 'yes'}
    data = dict(LISTS)
    data['/nodes/node1/storage/ocfstwin/content'] = [dict(v, volid=v['volid'].replace('ocfsdata:', 'ocfstwin:'))
                                                     for v in LISTS[DATA] if 'volid' in v]
    _i, _u, v, _c = run(Lists(data), storages=N.STORAGES + [twin])
    assert v['volume_count'] == 6 and v['provisioned_bytes'] == 190 * GIB


def test_a_volume_listed_without_its_size_or_used_leaves_that_sum_unknown_never_zero():
    data = dict(LISTS, **{CHAIN: [vol('ocfschain:105/vm-105-disk-0.qcow2', 64, None, 105)]})
    _i, _u, v, carry = run(Lists(data))
    assert v['allocated_bytes'] is None and v['provisioned_bytes'] == 190 * GIB and v['volume_count'] == 6
    # the one without a figure comes last in the list
    assert carry['ocfsdata']['rows'][-1]['volid'] == 'ocfschain:105/vm-105-disk-0.qcow2'
    data = dict(LISTS, **{CHAIN: [vol('ocfschain:105/vm-105-disk-0.qcow2', None, 1, 105)]})
    _i, _u, v, _c = run(Lists(data))
    assert (v['provisioned_bytes'], v['provisioned_pct']) == (None, None) and v['allocated_bytes'] == 76 * GIB
    assert v['provisioned_why'] == 'Proxmox VE listed a volume without its size'
    # a figure that is no whole number of bytes is none
    data = dict(LISTS, **{CHAIN: [dict(vol('ocfschain:105/vm-105-disk-0.qcow2', 1, 1, 105), size=-1, used=1.5)]})
    _i, _u, v, _c = run(Lists(data))
    assert (v['provisioned_bytes'], v['allocated_bytes']) == (None, None)
    assert P._bytes('2048') == 2048 and P._bytes(True) is None and P._bytes('12a') is None


def test_the_most_space_comes_first_and_only_so_many_are_kept(monkeypatch):
    monkeypatch.setattr(P, 'ROWS_MAX', 3)
    _i, _u, v, carry = run(Lists())
    assert [r['vmid'] for r in carry['ocfsdata']['rows']] == [103, 101, 102]
    # the sums are those of every volume
    assert v['volume_count'] == 6 and v['provisioned_bytes'] == 190 * GIB


# --- when and where it is read ------------------------------------------------------------------

def test_it_is_read_at_most_every_fifteen_minutes_per_datastore():
    lists = Lists()
    _i, _u, v, carry = run(lists)
    assert len(lists.asked) == 2
    lists.data[DATA] = LISTS[DATA][:1]
    for later in (60, 300, P.EVERY_S - 1):
        _i, _u, v, carry2 = run(lists, carry=carry, now=NOW + later)
        assert len(lists.asked) == 2, later
        assert v['provisioned_bytes'] == 190 * GIB and v['provisioned_at'] == NOW and carry2 == carry
    _i, _u, v, _c = run(lists, carry=carry, now=NOW + P.EVERY_S)
    assert len(lists.asked) == 4 and v['provisioned_bytes'] == 96 * GIB and v['provisioned_at'] == NOW + P.EVERY_S
    assert P.EVERY_S == 900


def test_the_nodes_are_asked_as_the_disk_scan_asks_them():
    probes = dict(PROBES, node1=ocfs2_probe.unreadable('node1 is not online in Proxmox VE', node='node1'))
    data = {'/nodes/node3/storage/ocfsdata/content': LISTS[DATA], '/nodes/node2/storage/ocfschain/content': LISTS[CHAIN]}
    lists = Lists(data)
    _i, _u, v, _c = run(lists, probes=probes)
    # a readable node first, the next one when it does not answer, never more than three
    assert lists.asked == ['/nodes/node2/storage/ocfschain/content', '/nodes/node2/storage/ocfsdata/content',
                           '/nodes/node3/storage/ocfsdata/content']
    assert v['provisioned_bytes'] == 190 * GIB
    lists = Lists({})
    _i, _u, v, _c = run(lists, probes=probes)
    assert lists.asked == ['/nodes/node2/storage/ocfschain/content', '/nodes/node3/storage/ocfschain/content',
                           '/nodes/node1/storage/ocfschain/content']
    assert v['provisioned_bytes'] is None
    assert v['provisioned_why'] == 'Proxmox VE did not list the content of the storage ocfschain'


def test_a_failed_read_keeps_the_last_figures_as_stale_until_they_are_too_old():
    lists = Lists()
    _i, _u, v, carry = run(lists)
    lists.data = {}
    for k in (1, 2):
        _i, _u, v, carry = run(lists, carry=carry, now=NOW + k * P.EVERY_S)
        assert v['provisioned_bytes'] == 190 * GIB and v['provisioned_stale'] is True and v['provisioned_at'] == NOW
        assert 'did not list the content' in v['provisioned_why'] and carry['ocfsdata']['rows']
    _i, _u, v, carry = run(lists, carry=carry, now=NOW + P.KEEP_S)
    # unknown is None, never 0, and the rows of that old read are gone with it
    assert v == {'provisioned_bytes': None, 'allocated_bytes': None, 'volume_count': None, 'provisioned_pct': None,
                 'provisioned_at': None, 'provisioned_stale': False,
                 'provisioned_why': 'Proxmox VE did not list the content of the storage ocfschain'}
    assert set(carry['ocfsdata']) == {'tried_at', 'why'}
    # the next good read brings it back
    lists.data = dict(LISTS)
    _i, _u, v, _c = run(lists, carry=carry, now=NOW + P.KEEP_S + P.EVERY_S)
    assert v['provisioned_bytes'] == 190 * GIB and v['provisioned_stale'] is False


@pytest.mark.parametrize('case,why', [
    ('disabled', 'the storage ocfschain on it is disabled, and Proxmox VE lists no volume of it'),
    ('none', 'no Proxmox VE storage lies on it'),
    ('unread', 'the storage list of Proxmox VE could not be read'),
])
def test_without_a_whole_list_the_figures_are_unknown(case, why):
    storages = {'disabled': [dict(s, disable=1) if s['storage'] == 'ocfschain' else s for s in N.STORAGES],
                'none': [s for s in N.STORAGES if s['storage'] not in ('ocfsdata', 'ocfschain')],
                'unread': []}[case]
    lists = Lists()
    _i, unknown, v, _c = run(lists, storages=storages)
    assert v['provisioned_bytes'] is None and v['volume_count'] is None and v['provisioned_why'] == why
    # without the option nothing more is said
    assert unknown == []


# --- the warning --------------------------------------------------------------------------------

def test_the_warning_comes_above_the_option_of_the_datastore_only():
    for warn in (None, 190, 200, 1000):
        its, unknown, _v, _c = run(Lists(), warn=warn)
        assert (its, unknown) == ([], []), warn
    its, unknown, _v, _c = run(Lists(), warn=150)
    assert unknown == [] and [(i['code'], i['severity'], i['storage']) for i in its] == \
        [('overcommit_high', 'warning', 'ocfsdata')]
    it = its[0]
    assert (it['percent'], it['limit'], it['provisioned_bytes'], it['size_bytes']) == (190.0, 150, 190 * GIB, 100 * GIB)
    for said in ('ocfsdata', '6 volume(s)', '190.0 GiB on 100.0 GiB', '190.0 %', '1.90 to 1', 'warning at 150 %'):
        assert said in it['message'], said
    # a domain PegaProx only found has no option of its own
    its, unknown, v, _c = run(Lists(), warn=150, managed=False)
    assert (its, unknown) == ([], []) and v['provisioned_pct'] == 190.0
    assert set(P.TITLES) == {'overcommit_high'} and 'overcommit_high' in H.ALERT_CODES


def test_while_the_option_is_set_figures_that_are_not_known_are_unknown(monkeypatch):
    its, unknown, _v, _c = run(Lists({}), warn=150)
    assert its == [] and unknown == [{'node': None, 'what': 'provisioned space of ocfsdata',
                                      'why': 'Proxmox VE did not list the content of the storage ocfschain'}]
    # held offline for a check or new slots: its storages list nothing, and that is no fault
    monkeypatch.setattr(E, 'offline_of', lambda ds, readable: {'held': True, 'running': []})
    its, unknown, _v, _c = run(Lists({}), warn=150)
    assert (its, unknown) == ([], [])
    # the size df gives is no figure either: the database row stands in
    monkeypatch.undo()
    blind = {n: dict(p, mounts={'state': 'error', 'error': 'x', 'mounts': [], 'more': False}) for n, p in PROBES.items()}
    _i, unknown, v, _c = run(Lists(), warn=150, probes=blind)
    assert v['provisioned_pct'] == 190.0 and unknown == []
    _i, unknown, v, _c = run(Lists(), warn=150, probes=blind, datastores=[store(overcommit_warn=150, size_bytes=None)])
    assert v['provisioned_pct'] is None and v['provisioned_why'] == 'the size of the filesystem is not known'
    assert [u['what'] for u in unknown] == ['provisioned space of ocfsdata']


def test_the_look_takes_the_module_with_its_carry_and_view():
    lists = Lists()
    res = E.health(dict(N.DOMAIN, managed=True), PROBES, storages=N.STORAGES, guests=[], lists=lists, now=NOW)
    assert res['views'][P.KEY]['ocfsdata']['provisioned_bytes'] == 190 * GIB
    assert res['carry'][P.KEY]['ocfsdata']['at'] == NOW
    again = E.health(dict(N.DOMAIN, managed=True), PROBES, storages=N.STORAGES, guests=[], lists=lists, now=NOW + 60,
                     carry=res['carry'])
    assert again['views'][P.KEY]['ocfsdata']['provisioned_at'] == NOW
    assert sorted(p for p in lists.asked if p.endswith('/content')) == sorted([DATA, CHAIN])


# --- the status ---------------------------------------------------------------------------------

def test_the_status_carries_the_figures_and_none_once_they_are_too_old():
    _i, _u, v, _c = run(Lists())
    view = {'ocfsdata': dict(v, extra='kept out')}
    assert P.public(view) == {'ocfsdata': v}
    views = [{'views': {P.KEY: P.public(view)}, 'datastores': [{'storeid': 'ocfsdata'}, {'storeid': 'other'}]}]
    P.status_fields(views, now=NOW + 60)
    ds, other = views[0]['datastores']
    assert {k: ds[k] for k in P.FIELDS} == v and other['provisioned_bytes'] is None
    assert other['provisioned_why'] == 'not read yet' and other['provisioned_stale'] is False
    views = [{'views': {P.KEY: P.public(view)}, 'datastores': [{'storeid': 'ocfsdata'}]}]
    P.status_fields(views, now=NOW + P.KEEP_S)
    ds = views[0]['datastores'][0]
    assert ds['provisioned_bytes'] is None and ds['provisioned_at'] is None and ds['volume_count'] is None
    assert ds['provisioned_why'] == f'the last read is more than {P.KEEP_S // 60} min old'
    # a view in another shape takes the status down with nothing
    P.status_fields([{'views': {P.KEY: 'x'}, 'datastores': [{'storeid': 'ocfsdata'}]}], now=NOW)


# --- through the status loop --------------------------------------------------------------------

DISK = 'ocfsdata:101/vm-101-disk-0.qcow2,size=32G'


@pytest.fixture
def loop(db, monkeypatch):
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(H, '_domain_clusters', [None])
    monkeypatch.setattr(H, '_discovered', {})
    monkeypatch.setattr(H, '_inflight', set())
    monkeypatch.setattr(H, '_active_since', [None])
    monkeypatch.setattr(H, '_last_prune', [0.0])
    monkeypatch.setattr(H, '_cycle', dict(H._cycle))
    monkeypatch.setattr(H, '_stop', threading.Event())
    monkeypatch.setattr(H, 'STEP_MAX', 0)
    monkeypatch.setattr(H, '_opener', Logins(health_answers(pve='9.2.25', fw=N.cluster_fw())))
    seed_domain()
    pve = Pve(guests={GUEST: ('node2', 'qemu', {'scsi0': DISK}, None)})
    for path, rows in pve.data.items():
        if path.endswith('/storage/ocfsdata/content'):
            for r in rows:
                r.update(size=32 * GIB, used=3 * GIB)
    cluster_managers[CID] = pve.manager()
    yield pve
    cluster_managers.pop(CID, None)


def test_a_look_adds_them_up_from_the_list_the_disk_scan_read(loop):
    assert H.run_cycle() is True
    v = H.status(CID)['domains'][0]
    got = v['views'][P.KEY]['ocfsdata']
    assert (got['provisioned_bytes'], got['allocated_bytes'], got['volume_count']) == (32 * GIB, 3 * GIB, 1)
    assert got['provisioned_pct'] == 32.0
    # one request per storage for both: the disk scan's
    asked = [p for p in loop.asked if '/content' in p]
    assert sorted(asked) == ['/nodes/node1/storage/ocfschain/content', '/nodes/node1/storage/ocfsdata/content']
    assert H.cached(CID, N.CLUSTER)['carry'][P.KEY]['ocfsdata']['rows'][0]['vmid'] == GUEST
    # the next cycle within the quarter hour: the scan reads, the figures are those kept
    assert H.run_cycle() is True
    assert len([p for p in loop.asked if '/content' in p]) == 4
    assert H.status(CID)['domains'][0]['views'][P.KEY]['ocfsdata']['provisioned_at'] == got['provisioned_at']
