"""A VMID that lost its guest while no guest list read could see it is noted all the same.

The time a number lost its guest (db.note_vmid_vacated) came from two guest list reads of one
running process: a number gone from the second, or holding a guest of the other type. The
first read after a start had nothing to compare with, a standby dropped what it saw and took
over with its own list, and a guest destroyed in Proxmox VE and made again on its number with
the same type between two reads looked the same in both. Backups, replication jobs and
library builds of the old guest then passed for the new one's.

Now the last list read is kept with the time its destroy tasks were read up to (db.vmid_seen,
shared with a standby). The first read after a start or a takeover compares with it and reads
the task log of every online node from then on, and a running process reads the destroy tasks
of /cluster/tasks every VACATED_TASKS_EVERY. A destroy that ended well is noted at its end. A
log that did not answer leaves the time where it was for the next start. MK Jan 2027
"""
import time
import types

import pytest

import pegaprox.core.manager as mgrmod
from pegaprox.core import ha
from pegaprox.models.tasks import PegaProxConfig

CID = 'cluster_1'


class _Resp:
    def __init__(self, data, status=200):
        self.status_code = status
        self._data = data

    def json(self):
        return {'data': self._data}


class _Pve:
    """The answers of one Proxmox VE cluster, by path; `asked` holds (path, params)."""

    def __init__(self, guests):
        self.guests = guests
        self.cluster_tasks = []
        self.nodes = [{'node': 'pve1', 'status': 'online'}, {'node': 'pve2', 'status': 'online'}]
        self.node_tasks = {}            # node -> task rows, or an int status
        self.asked = []

    def get(self, url, params=None, **kw):
        path = url.split('/api2/json', 1)[1]
        self.asked.append((path, dict(params or {})))
        if path == '/cluster/resources':
            return _Resp([dict(g) for g in self.guests])
        if path == '/cluster/tasks':
            return _Resp([dict(t) for t in self.cluster_tasks])
        if path == '/nodes':
            return _Resp(self.nodes)
        node = path.split('/')[2]
        rows = self.node_tasks.get(node, [])
        if isinstance(rows, int):
            return _Resp(None, rows)
        return _Resp([dict(t) for t in rows if t['type'] == params['typefilter']
                      and t['starttime'] >= params['since']])


def _manager(pve):
    """A manager as a fresh PegaProx process has it."""
    m = mgrmod.PegaProxManager(CID, PegaProxConfig({
        'name': 'lab', 'host': '127.0.0.1', 'api_port': 8006, 'user': 'root@pam', 'pass': 'x'}))
    m.is_connected, m.session = True, True
    m._create_session = lambda: types.SimpleNamespace(get=pve.get)
    return m


def _destroy(vmid, end, kind='qmdestroy', status='OK', node='pve1'):
    return {'upid': f'UPID:{node}:0:0:{int(end):08X}:{kind}:{vmid}:root@pam:', 'node': node, 'type': kind,
            'id': str(vmid), 'starttime': int(end) - 2, 'endtime': int(end), 'status': status}


@pytest.fixture
def active(monkeypatch):
    monkeypatch.setattr(ha, 'is_active', lambda: True)


def _node_logs_read(pve):
    return [(p, q) for p, q in pve.asked if p.startswith('/nodes/')]


# --- across a stop of PegaProx ----------------------------------------------------------------

def test_the_first_read_after_a_start_compares_with_the_list_kept(db, active):
    pve = _Pve([{'vmid': 100, 'type': 'qemu'}, {'vmid': 101, 'type': 'qemu'}, {'vmid': 102, 'type': 'lxc'}])
    _manager(pve).get_vm_resources()
    # PegaProx is stopped; in PVE VM 100 is deleted and a VM is made where container 102 was
    pve.guests[:] = [{'vmid': 101, 'type': 'qemu'}, {'vmid': 102, 'type': 'qemu'}]
    before = time.time()
    _manager(pve).get_vm_resources()
    assert db.vmid_vacated_at(CID, 100) >= before
    assert db.vmid_vacated_at(CID, 102) >= before
    assert db.vmid_vacated_at(CID, 101) == 0.0


def test_a_guest_made_again_with_the_same_type_while_stopped_is_told_by_the_node_log(db, active):
    pve = _Pve([{'vmid': 100, 'type': 'qemu'}, {'vmid': 200, 'type': 'lxc'}])
    _manager(pve).get_vm_resources()
    _, read_to = db.vmid_seen(CID)
    end = int(read_to) + 60
    pve.node_tasks = {
        'pve1': [_destroy(100, end)],
        'pve2': [_destroy(200, end + 5, kind='vzdestroy'),
                 _destroy(300, end, status='unable to remove disk'),
                 _destroy(400, read_to - 900)],         # ended before the list kept
    }
    # begun long before the list kept, ended after it
    pve.node_tasks['pve2'].append(dict(_destroy(500, end), starttime=int(read_to) - 3000))
    pve.nodes.append({'node': 'pve3', 'status': 'offline'})
    # the same numbers with the same types again, after the restart
    _manager(pve).get_vm_resources()
    assert db.vmid_vacated_at(CID, 100) == end
    assert db.vmid_vacated_at(CID, 200) == end + 5
    assert db.vmid_vacated_at(CID, 300) == 0.0, 'a failed destroy may have left the guest'
    assert db.vmid_vacated_at(CID, 400) == 0.0
    assert db.vmid_vacated_at(CID, 500) == end
    asked = _node_logs_read(pve)
    assert sorted((p, q['typefilter']) for p, q in asked) == [
        ('/nodes/pve1/tasks', 'qmdestroy'), ('/nodes/pve1/tasks', 'vzdestroy'),
        ('/nodes/pve2/tasks', 'qmdestroy'), ('/nodes/pve2/tasks', 'vzdestroy')]
    assert all(q['since'] == int(read_to - mgrmod.VACATED_SCAN_OVERLAP) and q['source'] == 'all'
               for _, q in asked)


def test_a_node_log_that_did_not_answer_is_read_again_at_the_next_start(db, active):
    pve = _Pve([{'vmid': 100, 'type': 'qemu'}])
    _manager(pve).get_vm_resources()
    _, read_to = db.vmid_seen(CID)
    pve.node_tasks = {'pve2': 500}
    m = _manager(pve)
    m.get_vm_resources()
    pve.guests.append({'vmid': 101, 'type': 'qemu'})
    m.get_vm_resources()
    guests, kept_to = db.vmid_seen(CID)
    assert guests == {100: 'qemu', 101: 'qemu'} and kept_to == read_to
    # and once every node answered, from then on
    pve.node_tasks = {}
    _manager(pve).get_vm_resources()
    assert db.vmid_seen(CID)[1] > read_to


def test_a_first_start_goes_from_there_on(db, active):
    pve = _Pve([{'vmid': 100, 'type': 'qemu'}])
    pve.node_tasks = {'pve1': [_destroy(100, time.time() - 3600)]}
    _manager(pve).get_vm_resources()
    assert db.vmid_vacated_at(CID, 100) == 0.0
    assert not _node_logs_read(pve)
    assert db.vmid_seen(CID)[0] == {100: 'qemu'}


# --- in a running PegaProx --------------------------------------------------------------------

def test_a_guest_destroyed_and_made_again_between_two_reads_is_told_by_its_task(db, active, monkeypatch):
    monkeypatch.setattr(mgrmod, 'VACATED_TASKS_EVERY', 0)
    pve = _Pve([{'vmid': 100, 'type': 'qemu'}, {'vmid': 101, 'type': 'qemu'}])
    m = _manager(pve)
    m.get_vm_resources()
    end = int(time.time())
    pve.cluster_tasks = [_destroy(100, end), _destroy(101, end, status='VM is locked (backup)'),
                         {'upid': 'x', 'type': 'qmdestroy', 'id': '102', 'starttime': end, 'status': ''},
                         _destroy(103, end - 3600)]     # before this process, from another instance
    m.get_vm_resources()
    assert db.vmid_vacated_at(CID, 100) == end
    assert db.vmid_vacated_at(CID, 101) == 0.0
    assert db.vmid_vacated_at(CID, 102) == 0.0, 'still running'
    assert db.vmid_vacated_at(CID, 103) == 0.0


def test_the_task_list_is_read_every_so_often_not_on_every_read(db, active):
    pve = _Pve([{'vmid': 100, 'type': 'qemu'}])
    m = _manager(pve)
    for _ in range(5):
        m.get_vm_resources()
    assert not [p for p, _ in pve.asked if p == '/cluster/tasks']
    m._vacated_tasks_at -= mgrmod.VACATED_TASKS_EVERY
    m.get_vm_resources()
    assert [p for p, _ in pve.asked].count('/cluster/tasks') == 1


# --- a standby that takes over ----------------------------------------------------------------

def test_a_standby_takes_over_with_the_list_of_the_active(db, monkeypatch):
    side = {'active': True}
    monkeypatch.setattr(ha, 'is_active', lambda: side['active'])
    pve = _Pve([{'vmid': 100, 'type': 'qemu'}])
    _manager(pve).get_vm_resources()           # the active, whose row the standby holds by sync
    side['active'] = False
    standby = _manager(pve)
    pve.guests[:] = []
    standby.get_vm_resources()                 # VM 100 goes while the active is down
    assert db.vmid_vacated_at(CID, 100) == 0.0
    side['active'] = True
    before = time.time()
    standby.get_vm_resources()
    assert db.vmid_vacated_at(CID, 100) >= before


def test_the_list_kept_goes_to_a_standby():
    assert 'vmid_seen' in ha.SYNC_TABLES
