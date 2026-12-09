"""200 nodes in 25 OCFS2 domains of one cluster: the maintenance gate of a node logs in to the
eight nodes of its own domain, once each and side by side, and is through within twice the time
of one login and probe. The fill guard of a snapshot schedule over 10,000 guests reads one storage list
per 15 s and not one guest config while every datastore has room.

Time runs a hundred times faster, as in the status cycle test: a node takes 10 ms to log in and
30 ms to answer its probe instead of about 1 s and 3 s. The answers are parsed for real, and that
CPU time does not run faster, so a span is judged as it would take at real scale.

MK Dec 2026
"""
import time

import pytest

import _ocfs2_node as N
from _ocfs2_pve import Logins, Pve
from pegaprox.background import ocfs2_health as H
from pegaprox.core import nodejobs, ocfs2_fill as FI, ocfs2_flows as FL, ocfs2_maint as M, ocfs2_state

SCALE = 100
LOGIN_S, PROBE_S = 1.0, 3.0
DOMAINS, PER_DOMAIN = 25, 8
CID = 'cl0'
GIB = 1024 ** 3
GUESTS = 10000


def _name(k):
    return 'pp' + f'{k:02d}'.rjust(10, 'x')


def _lun(k, kind):
    return f'36001405{kind}{k:024x}'


def _nodes(k):
    return [f'd{k:02d}n{j}' for j in range(PER_DOMAIN)]


def _real(took, cpu):
    return max(0.0, took - cpu) * SCALE + cpu


@pytest.fixture
def fleet(db, monkeypatch):
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(H, '_discovered', {})
    monkeypatch.setattr(FI, '_rows', {})
    monkeypatch.setattr(FI, '_levels', {})
    clock = [5000.0]
    monkeypatch.setattr(FI, '_mono', lambda: clock[0])
    answers = {}
    for k in range(DOMAINS):
        name, nodes = _name(k), _nodes(k)
        ocfs2_state.insert_domain(CID, name, threshold=61,
                                  nodes=[{'node': n, 'number': j + 1, 'ip': f'10.0.{k}.{j + 1}'}
                                         for j, n in enumerate(nodes)],
                                  luns=[{'wwid': _lun(k, 'a'), 'uuid': f'{k:032X}', 'role': 'heartbeat'}])
        for n in nodes:
            # a member as healthy as the made-up node1, in this domain's o2cb cluster
            answers[n] = N.frame(N.bodies(1, hostname=n, configfs_clusters=[name], mounted=False), full=False)
    pve = Pve(nodes=sorted(answers), storages=[], cluster_nodes=[])
    mgr = pve.manager(CID)
    mgr.id = CID
    mgr.nodes_in_maintenance = {}
    mgr._maint_exit_held = {}
    logins = Logins(answers, latency=PROBE_S / SCALE, login_latency=LOGIN_S / SCALE)
    monkeypatch.setattr(FL, '_opener', logins)
    return mgr, pve, logins, clock


def test_the_maintenance_gate_reads_the_nodes_of_its_own_domain_only(fleet):
    mgr, _pve, logins, _clock = fleet
    mine = _nodes(7)
    t0, c0 = time.monotonic(), time.process_time()
    assert M.maintenance_refusal(mgr, mine[3]) is None
    took, cpu = time.monotonic() - t0, time.process_time() - c0
    assert sorted(logins.count) == mine and set(logins.count.values()) == {1}
    assert max(logins.most.values()) <= nodejobs.FANOUT
    # the eight logins and probes run side by side, not one after the other for the whole cluster
    assert _real(took, cpu) < 2 * (LOGIN_S + PROBE_S), (took, cpu)


def test_a_gate_that_refuses_has_read_no_other_domain_either(fleet):
    mgr, _pve, logins, _clock = fleet
    mgr.nodes_in_maintenance = {_nodes(12)[0]: object()}
    v = M.maintenance_refusal(mgr, _nodes(12)[5])
    assert v['code'] == 'ocfs2_second_node'
    assert sorted(logins.count) == _nodes(12)


def _datastores(pve):
    """A datastore in each domain, with room, and its rows in the storage list."""
    rows = []
    for k in range(DOMAINS):
        sid = f'ds{k:02d}'
        ocfs2_state.insert_datastore(_name(k), storeid=sid, wwid=_lun(k, 'b'), fs_uuid=f'{k + 100:032X}', slots=16,
                                     cluster_size=1048576, size_bytes=1024 * GIB, localalloc_mb=4096,
                                     snapshot_mode='internal')
        rows += [{'type': 'storage', 'storage': sid, 'node': n, 'status': 'available', 'shared': 1,
                  'maxdisk': 1024 * GIB, 'disk': 100 * GIB} for n in _nodes(k)]
    pve.data['/cluster/resources?type=storage'] = rows


def test_a_snapshot_schedule_over_ten_thousand_guests_reads_one_storage_list(fleet):
    mgr, pve, _logins, clock = fleet
    _datastores(pve)
    t0, c0 = time.monotonic(), time.process_time()
    for i in range(GUESTS):
        k = i % DOMAINS
        assert FI.snapshot_refusal(mgr, CID, _nodes(k)[i % PER_DOMAIN], 1000 + i, 'qemu') is None
    cpu = time.process_time() - c0
    assert pve.asked.count('/cluster/resources?type=storage') == 1
    # every datastore has room: no guest config is read to find out where its volumes are
    assert not [p for p in pve.asked if p.endswith('/config')]
    # the figures are worked out once per list, not once per guest: a few milliseconds at most,
    # where the snapshot call itself takes a hundred times that
    assert cpu / GUESTS < 0.005, (cpu, time.monotonic() - t0)
    clock[0] += FI.CACHE_S
    assert FI.snapshot_refusal(mgr, CID, _nodes(0)[0], 999, 'qemu') is None
    assert pve.asked.count('/cluster/resources?type=storage') == 2
