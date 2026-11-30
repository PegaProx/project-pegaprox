"""What the status loop (background/ocfs2_health.py) keeps besides the items: per datastore the
nodes that have it mounted and its size from df, per node the version of the node scripts it
runs - and a warning for a node of a managed domain whose node scripts are not the ones
this PegaProx ships, which "Update node scripts" puts right. A node that could not be read
is none of these: left out of the versions, never counted as mounted.

MK Nov 2026
"""
import threading

import pytest

import _ocfs2_node as N
from _ocfs2_pve import CID, Logins, Pve, health_answers, seed_domain
from pegaprox.background import ocfs2_health as H
from pegaprox.globals import cluster_managers


@pytest.fixture
def loop(db, monkeypatch):
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(H, '_domain_clusters', [None])
    monkeypatch.setattr(H, '_discovered', {})
    monkeypatch.setattr(H, '_inflight', set())
    monkeypatch.setattr(H, '_cycle', dict(H._cycle))
    monkeypatch.setattr(H, '_stop', threading.Event())
    monkeypatch.setattr(H, 'STEP_MAX', 0)
    seed_domain()
    cluster_managers[CID] = Pve().manager()
    yield monkeypatch
    cluster_managers.pop(CID, None)


def _look(monkeypatch, answers):
    monkeypatch.setattr(H, '_opener', Logins(answers))
    assert H.run_cycle() is True
    return H.status(CID)['domains'][0]


def _stamp(version):
    body = N.bodies(1)['pp_conf']
    return [ln.replace(f"VERSION={N.SHIPPED['version']}", f'VERSION={version}') for ln in body]


def test_a_look_keeps_who_has_a_datastore_mounted_its_size_and_the_node_scripts(loop):
    answers = health_answers(fw=N.cluster_fw(), per_node={2: {'mounted': False}})
    v = _look(loop, answers)
    ds = v['datastores'][0]
    assert ds['mounted_on'] == ['node1', 'node3'] and ds['mounts_unread'] == []
    assert (ds['size_bytes'], ds['used_bytes']) == (107374182400, 14600372224)
    assert v['scripts'] == {n: N.SHIPPED['version'] for n in N.NODES}
    assert 'scripts_outdated' not in {i['code'] for i in v['items']}


def test_a_node_on_other_node_scripts_is_a_warning_and_one_without_any_too(loop):
    answers = health_answers(fw=N.cluster_fw(), per_node={1: {'override': {'pp_conf': _stamp(0)}},
                                                          3: {'override': {'pp_conf': ['dir 0']}}})
    v = _look(loop, answers)
    outdated = sorted(i['node'] for i in v['items'] if i['code'] == 'scripts_outdated')
    assert outdated == ['node1', 'node3']
    assert all(i['severity'] == 'warning' for i in v['items'] if i['code'] == 'scripts_outdated')
    assert v['scripts'] == {'node1': 0, 'node2': N.SHIPPED['version'], 'node3': None}
    assert H.title('scripts_outdated') in H.TITLES.values()


def test_a_node_that_was_not_read_is_neither_mounted_nor_on_any_version(loop):
    answers = health_answers(fw=N.cluster_fw())
    answers['node2'] = None
    v = _look(loop, answers)
    assert v['datastores'][0]['mounted_on'] == ['node1', 'node3']
    assert 'node2' not in v['scripts']
    assert 'scripts_outdated' not in {i['code'] for i in v['items']}


def test_a_node_whose_mounts_tell_nothing_is_named_unread_not_unmounted(loop):
    # node2 answers, but its mount list does not parse; node3 does not answer at all
    answers = health_answers(fw=N.cluster_fw(), per_node={2: {'override': {'mounts': ['garbage']}}})
    answers['node3'] = None
    v = _look(loop, answers)
    ds = v['datastores'][0]
    assert ds['mounted_on'] == ['node1'] and ds['mounts_unread'] == ['node2', 'node3']
    assert H.public_view(v)['datastores'][0]['mounts_unread'] == ['node2', 'node3']


def test_a_cut_mount_list_without_the_datastore_says_nothing_about_it(loop):
    cut = ['mount /mnt/pve/other /dev/mapper/x 252:99 rw', 'check skipped', 'more', 'mounts 2']
    v = _look(loop, health_answers(fw=N.cluster_fw(), per_node={2: {'override': {'mounts': cut}}}))
    ds = v['datastores'][0]
    assert ds['mounted_on'] == ['node1', 'node3'] and ds['mounts_unread'] == ['node2']


def test_without_a_readable_node_the_mounts_are_unknown_not_none(loop):
    v = _look(loop, {n: None for n in N.NODES})
    assert v['datastores'][0]['mounted_on'] is None and v['scripts'] == {}


def test_a_discovered_domain_gets_no_drift_warning(loop):
    t = H._discovered_target(CID, 'ppfound000001', {'nodes': ['node1'], 'numbers': {'node1': 1},
                                                     'hb_wwids': [], 'datastores': []})
    assert H._script_items(t, {'node1': (0, 'x')}) == []


def test_mount_lists_all_cut_short_without_the_datastore_leave_it_unknown(loop):
    # every node answers, but each list stops before it reaches the mountpoint: no node
    # says the datastore is mounted, and none says it is not
    cut = ['mount /mnt/pve/other /dev/mapper/x 252:99 rw', 'check skipped', 'more', 'mounts 2']
    v = _look(loop, health_answers(fw=N.cluster_fw(), override={'mounts': cut}))
    ds = v['datastores'][0]
    assert ds['mounted_on'] is None and ds['mounts_unread'] == ['node1', 'node2', 'node3']


def test_one_whole_mount_list_without_the_datastore_tells_it_is_not_mounted_there(loop):
    cut = ['mount /mnt/pve/other /dev/mapper/x 252:99 rw', 'check skipped', 'more', 'mounts 2']
    answers = health_answers(fw=N.cluster_fw(), per_node={1: {'override': {'mounts': cut}},
                                                          2: {'mounted': False},
                                                          3: {'override': {'mounts': cut}}})
    ds = _look(loop, answers)['datastores'][0]
    assert ds['mounted_on'] == [] and ds['mounts_unread'] == ['node1', 'node3']
