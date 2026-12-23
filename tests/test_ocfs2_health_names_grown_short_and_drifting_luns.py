"""The size, slot and maintenance items of the OCFS2 status (core/ocfs2_grow.py and
core/ocfs2_maint.py, both item modules of ocfs2_eval.health).

For a managed domain: a node that sees the LUN smaller than the filesystem (critical, it will
not mount it again), nodes that see it in different sizes (warning), a LUN every node sees
1 GiB or more larger (info), a MIN_SIZE in a node's conf that is not the row's (warning), fewer
slots than nodes (critical) or no spare one (warning). A node holding the maintenance marker
is info while PegaProx has it in maintenance, a warning otherwise; only in maintenance its
unmounted datastores are no fault. Every code has its title,
and the public view of either module names no WWID.

MK Dec 2026
"""
import pytest

from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_eval as E, ocfs2_grow, ocfs2_maint
from _ocfs2_node import CLUSTER_NODES, DATA, DOMAIN, STORAGES, cluster_fw, domain

GIB = 1024 ** 3
GOOD = {'pve': '9.3.1', 'fw': cluster_fw()}
MANAGED = dict(DOMAIN, managed=True)


def check(probes, dom=MANAGED, **kw):
    return E.health(dom, probes, storages=STORAGES, cluster_nodes=CLUSTER_NODES, **kw)


def _items(res, *codes):
    return [(i['code'], i['severity'], i.get('node')) for i in res['items'] if i['code'] in codes]


SIZE = ('lun_smaller_than_filesystem', 'lun_size_differs', 'lun_grown', 'min_size_drift', 'slots_too_few',
        'slots_no_spare')


def _map(probes, node, size):
    probes[node]['blockdev']['maps'][DATA]['size_bytes'] = size


def test_a_healthy_domain_has_none_of_them():
    assert _items(check(domain(**GOOD)), *SIZE, 'maint_node_out', 'maint_marker_stale') == []


def test_a_lun_a_node_sees_smaller_than_its_filesystem_is_critical():
    probes = domain(**GOOD)
    _map(probes, 'node2', 90 * GIB)
    got = _items(check(probes), *SIZE)
    assert ('lun_smaller_than_filesystem', 'critical', 'node2') in got
    assert ('lun_size_differs', 'warning', None) in got


def test_a_lun_the_same_size_as_its_filesystem_is_nothing():
    probes = domain(**GOOD)
    for n in probes:
        _map(probes, n, 100 * GIB)
    assert _items(check(probes), *SIZE) == []


def test_a_lun_every_node_sees_larger_is_info():
    probes = domain(**GOOD)
    for n in probes:
        _map(probes, n, 150 * GIB)
    got = check(probes)
    assert _items(got, *SIZE) == [('lun_grown', 'info', None)]
    item = next(i for i in got['items'] if i['code'] == 'lun_grown')
    assert item['lun_size_bytes'] == 150 * GIB


def test_the_view_has_the_largest_map_a_node_sees_and_whether_it_can_grow():
    probes = domain(**GOOD)
    for n in probes:
        _map(probes, n, 150 * GIB)
    assert check(probes)['views']['ocfs2_grow'] == {'ocfsdata': {'lun_size_bytes': 150 * GIB, 'can_grow': True}}
    _map(probes, 'node3', 160 * GIB)
    view = check(probes)['views']['ocfs2_grow']
    assert view == {'ocfsdata': {'lun_size_bytes': 160 * GIB, 'can_grow': False}}
    # numbers only, for whoever may see the storage
    assert ocfs2_grow.public(view) == view


def test_less_than_a_gib_more_is_not_called_grown():
    probes = domain(**GOOD)
    for n in probes:
        _map(probes, n, 100 * GIB + GIB - 1)
    assert _items(check(probes), *SIZE) == []


def test_a_min_size_that_is_not_the_rows_is_a_warning():
    probes = domain(per_node={3: {'conf_extra': {'ocfsdata.conf': {'MIN_SIZE': str(90 * GIB)}}}}, **GOOD)
    assert ('min_size_drift', 'warning', 'node3') in _items(check(probes), *SIZE)


@pytest.mark.parametrize('slots,want', [(8, []), (3, [('slots_no_spare', 'warning', None)]),
                                        (2, [('slots_too_few', 'critical', None)])])
def test_slots_against_the_nodes(slots, want):
    dom = dict(MANAGED, datastores=[dict(DOMAIN['datastores'][0], slots=slots)])
    assert _items(check(domain(**GOOD), dom), 'slots_too_few', 'slots_no_spare') == want


def test_a_discovered_domain_gets_no_size_items():
    probes = domain(**GOOD)
    _map(probes, 'node2', 90 * GIB)
    assert _items(check(probes, DOMAIN), *SIZE) == []


def test_a_node_held_out_is_info_in_maintenance_and_a_warning_outside_it():
    probes = domain(per_node={2: {'hold': '1764590000', 'mounted': False}}, **GOOD)
    assert ('maint_node_out', 'info', 'node2') in _items(check(probes, maintenance=('node2',)), 'maint_node_out')
    got = _items(check(probes), 'maint_node_out', 'maint_marker_stale')
    assert got == [('maint_marker_stale', 'warning', 'node2')]


def test_a_node_out_for_maintenance_raises_no_datastore_alarm():
    # its datastores were unmounted on purpose: no critical item, no critical domain, no page
    probes = domain(per_node={2: {'hold': '1764590000', 'mounted': False}}, **GOOD)
    # its unmount left the lock domain: the others no longer count it
    for n in ('node1', 'node3'):
        for dlm in probes[n]['locks']['dlm'].values():
            dlm['domain_map'] = [x for x in dlm['domain_map'] if x != 2]
    res = check(probes, maintenance=('node2',))
    assert _items(res, 'datastore_not_mounted') == []
    assert not [i for i in res['items'] if i['severity'] == 'critical'], res['items']
    # the marker without PegaProx maintenance is a node that should have them mounted
    assert ('datastore_not_mounted', 'critical', 'node2') in _items(check(probes), 'datastore_not_mounted')
    # and maintenance without the marker (not left yet, or a failed leave) as well
    bare = domain(per_node={2: {'mounted': False}}, **GOOD)
    assert ('datastore_not_mounted', 'critical', 'node2') in _items(check(bare, maintenance=('node2',)),
                                                                    'datastore_not_mounted')


def test_every_code_has_its_title_and_no_view_names_a_wwid():
    titles, infos = H.titles(), H.info_titles()
    for code in ('lun_smaller_than_filesystem', 'lun_size_differs', 'min_size_drift', 'slots_too_few',
                 'slots_no_spare', 'fill_locked', 'maint_marker_stale'):
        assert code in titles, code
    for code in ('lun_grown', 'maint_node_out'):
        assert code in infos, code
    assert ocfs2_grow.public({'x': DATA}) == {} and ocfs2_maint.public({'x': DATA}) == {}


def test_the_items_reach_the_status_through_the_item_modules():
    assert ('ocfs2_grow', ocfs2_grow) in E.item_modules() and ('ocfs2_maint', ocfs2_maint) in E.item_modules()
