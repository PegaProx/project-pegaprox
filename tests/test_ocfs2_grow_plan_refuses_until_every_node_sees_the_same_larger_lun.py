"""Online grow of a datastore (core/ocfs2_grow.py, ops datastore-rescan and datastore-grow),
planned against the made-up cluster of _ocfs2_flows and its grow step (_ocfs2_fake_grow).

A grow is refused unless every node of the domain has the datastore mounted read-write from
its own LUN, sees that LUN on two or more paths that are all active and ready (SCSI paths
only), runs no recovery and no tunefs.ocfs2, and all of them agree on a size at least 1 GiB
above the filesystem. A smaller LUN is refused as such; so is more than 2^32 clusters, a
domain that is not sound, and a region LUN at a tolerance of 0. Both ops sit behind
ocfs2_online_grow on top of the main switch. The target is floored to whole clusters.

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
import _ocfs2_fake_grow as G
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env, plan
from pegaprox.core import ocfs2_files as F, ocfs2_grow, ocfs2_state

GIB = 1024 ** 3
MIB = 1024 ** 2


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=[dict(s) for s in WITH_DATASTORE])
    db_domain()
    ocfs2_state.save_switch('ocfs2_online_grow', True)
    monkeypatch.setitem(N.SIZES, N.DATA, 100 * GIB)
    G.state(e.c)
    return e


def _grown(env, size):
    st = G.state(env.c)
    st['lun'] = size
    for g in st['nodes'].values():
        g['map'] = size
        for p in g['paths']:
            p['bytes'] = size


def _refusals(p):
    return {(i['code'], i.get('node')) for i in p.refusals}


def test_a_lun_every_node_sees_larger_gives_a_plan_to_the_floored_size(env):
    _grown(env, 150 * GIB + 3 * MIB + 17)
    p = plan(env, 'datastore-grow', {'storeid': 'ocfsdata'})
    assert p.ok, p.public()['refusals']
    f = p.facts
    assert f['target_bytes'] == 150 * GIB + 3 * MIB and f['target_blocks'] == f['target_bytes'] // 4096
    assert f['fs_size_bytes'] == 100 * GIB and f['tunefs_node'] == 'node1'
    assert [s['id'] for s in p.steps] == ['recheck', 'tunefs', 'verify', 'database', 'files']
    assert p.public()['confirm'] == {'password': True, 'type_text': []}
    assert 'grow_irreversible' in {i['code'] for i in p.items}


def test_rescan_needs_no_password_and_writes_nothing_in_its_plan(env):
    p = plan(env, 'datastore-rescan', {'storeid': 'ocfsdata'})
    assert p.ok and p.public()['confirm']['password'] is False
    assert [s['id'] for s in p.steps] == ['rescan', 'resize']
    assert {c[1] for c in env.c.calls} <= {'probe-health', 'grow:measure'}


@pytest.mark.parametrize('switch', ['ocfs2_enabled', 'ocfs2_online_grow'])
@pytest.mark.parametrize('op', ['datastore-grow', 'datastore-rescan'])
def test_each_switch_alone_refuses(env, switch, op):
    _grown(env, 150 * GIB)
    ocfs2_state.save_switch(switch, False)
    p = plan(env, op, {'storeid': 'ocfsdata'})
    want = 'switched_off' if switch == 'ocfs2_enabled' else 'grow_switched_off'
    assert want in {c for c, _n in _refusals(p)}


def _node(env, n):
    return G.state(env.c)['nodes'][n]


@pytest.mark.parametrize('change,code', [
    (lambda env: env.c.nodes['node2'].mounts.pop('ocfsdata'), 'grow_not_mounted'),
    (lambda env: _node(env, 'node2').update(ro=True), 'grow_not_mounted'),
    (lambda env: _node(env, 'node2')['paths'][1].update(state='failed', checker='faulty'), 'grow_paths'),
    (lambda env: _node(env, 'node2')['paths'][1].update(checker='ghost'), 'grow_paths'),
    (lambda env: _node(env, 'node2')['paths'].pop(), 'grow_paths'),
    (lambda env: _node(env, 'node2')['paths'][1].update(dev='nvme0n1'), 'grow_path_kind'),
    (lambda env: _node(env, 'node2').update(recovery=[3]), 'grow_recovery_running'),
    (lambda env: _node(env, 'node2').update(tunefs=True), 'grow_tunefs_running'),
])
def test_one_node_that_is_not_ready_refuses_with_its_name(env, change, code):
    _grown(env, 150 * GIB)
    change(env)
    p = plan(env, 'datastore-grow', {'storeid': 'ocfsdata'})
    assert (code, 'node2') in _refusals(p), _refusals(p)


def test_two_of_three_active_paths_are_not_enough(env):
    _grown(env, 150 * GIB)
    g = _node(env, 'node3')
    g['paths'].append({'dev': 'sdx', 'state': 'failed', 'checker': 'faulty', 'bytes': 150 * GIB})
    assert ('grow_paths', 'node3') in _refusals(plan(env, 'datastore-grow', {'storeid': 'ocfsdata'}))


def test_a_node_held_out_for_maintenance_is_named_as_such(env):
    _grown(env, 150 * GIB)
    env.c.nodes['node2'].mounts.pop('ocfsdata')
    env.c.nodes['node2'].maint_marker = 1764590000
    p = plan(env, 'datastore-grow', {'storeid': 'ocfsdata'})
    msg = next(i['message'] for i in p.refusals if i['code'] == 'grow_not_mounted')
    assert 'finish the maintenance of node2' in msg


def test_nodes_that_see_different_sizes_refuse(env):
    _grown(env, 150 * GIB)
    _node(env, 'node3')['map'] = 120 * GIB
    p = plan(env, 'datastore-grow', {'storeid': 'ocfsdata'})
    assert 'grow_sizes_differ' in {c for c, _n in _refusals(p)}


def test_less_than_a_gib_more_is_nothing_to_grow(env):
    _grown(env, 100 * GIB + 1023 * MIB)
    assert 'grow_nothing' in {c for c, _n in _refusals(plan(env, 'datastore-grow', {'storeid': 'ocfsdata'}))}


def test_a_lun_smaller_than_its_filesystem_never_shrinks_it(env):
    _grown(env, 99 * GIB)
    p = plan(env, 'datastore-grow', {'storeid': 'ocfsdata'})
    assert 'lun_smaller_than_filesystem' in {c for c, _n in _refusals(p)}
    # exactly the size is no refusal of that kind, only nothing to grow
    _grown(env, 100 * GIB)
    codes = {c for c, _n in _refusals(plan(env, 'datastore-grow', {'storeid': 'ocfsdata'}))}
    assert 'lun_smaller_than_filesystem' not in codes and 'grow_nothing' in codes


def test_more_clusters_than_ocfs2_addresses_refuse(env, monkeypatch):
    monkeypatch.setattr(ocfs2_grow, 'CLUSTERS_MAX', 150 * 1024 - 1)
    _grown(env, 150 * GIB)
    assert 'grow_too_large' in {c for c, _n in _refusals(plan(env, 'datastore-grow', {'storeid': 'ocfsdata'}))}


def test_a_node_that_does_not_answer_refuses(env):
    _grown(env, 150 * GIB)
    env.c.fail[('node3', 'grow:measure')] = 'multipathd did not list its maps'
    assert ('node_unreadable', 'node3') in _refusals(plan(env, 'datastore-grow', {'storeid': 'ocfsdata'}))


def test_a_domain_that_is_not_sound_refuses(env):
    _grown(env, 150 * GIB)
    env.c.nodes['node2'].files[F.CLUSTER_CONF] += '\n# edited\n'
    p = plan(env, 'datastore-grow', {'storeid': 'ocfsdata'})
    assert {c for c, _n in _refusals(p)} & {'cluster_conf_differs', 'cluster_conf_drift'}


def _regions(monkeypatch, rows):
    real = ocfs2_state.list_domains

    def listed(cid):
        out = real(cid)
        for d in out:
            d['regions'] = [dict(r, position=k) for k, r in enumerate(rows, 1)]
        return out
    monkeypatch.setattr(ocfs2_state, 'list_domains', listed)


DATA_REGION = {'wwid': N.DATA, 'uuid': N.DATA_UUID, 'role': 'data'}


def test_a_region_lun_without_a_spare_region_does_not_grow(env, monkeypatch):
    _grown(env, 150 * GIB)
    # two regions tolerate the loss of none: a hanging reload of the map would fence every node
    _regions(monkeypatch, [DATA_REGION, {'wwid': N.HB[0], 'uuid': N.REGIONS[0], 'role': 'heartbeat'}])
    assert 'grow_region_no_margin' in {c for c, _n in _refusals(plan(env, 'datastore-grow', {'storeid': 'ocfsdata'}))}


def test_a_region_lun_of_a_domain_with_one_to_spare_grows(env, monkeypatch):
    _grown(env, 150 * GIB)
    _regions(monkeypatch, [DATA_REGION] + [{'wwid': w, 'uuid': u, 'role': 'heartbeat'} for w, u in zip(N.HB, N.REGIONS)])
    assert 'grow_region_no_margin' not in {c for c, _n in _refusals(plan(env, 'datastore-grow',
                                                                         {'storeid': 'ocfsdata'}))}


def test_an_unknown_datastore_refuses(env):
    p = plan(env, 'datastore-grow', {'storeid': 'nosuch'})
    assert 'no_datastore' in {c for c, _n in _refusals(p)}


def test_the_files_only_path_puts_a_stale_min_size_in_line(env):
    # the filesystem has its size, the row and one node's conf do not
    with_row = ocfs2_state.list_domains(CID)[0]['datastores'][0]
    assert with_row['size_bytes'] == 100 * GIB
    ocfs2_state.update_datastore(CID, 'ocfsdata', size_bytes=90 * GIB)
    _grown(env, 100 * GIB)
    p = plan(env, 'datastore-grow', {'storeid': 'ocfsdata'})
    assert p.ok, p.public()['refusals']
    assert [s['id'] for s in p.steps] == ['database', 'files'] and p.facts['files_only'] is True
    assert 'grow_files_only' in {i['code'] for i in p.items}
