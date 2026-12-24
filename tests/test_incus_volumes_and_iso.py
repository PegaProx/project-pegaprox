"""The pools and volumes of an Incus cluster in the shapes of Proxmox VE (core/incus_storage.py
get_storage_list, get_datastores, get_datastore_content, get_iso_list,
delete_datastore_content), and the routes that answer with them.

A read that was not read is an UnreadList or UnreadDict, never an empty list; a guest's own
volume carries its vmid, so a confined caller sees its guests' volumes only; a volume is
deleted through the policy, a missing one and a foreign one read the same.
On the lab fake. MK Dec 2026 (#542)
"""
import pytest

from _incus_env import lab_fake
from _incus_infra_env import (ADMIN, CID, CONFINED, USER, _no_claims_left, app_lab, lab, listed, manager,  # noqa: F401
                              mgr, writes)
from pegaprox.core import incus_storage
from pegaprox.core.manager import UnreadDict, UnreadList

GIB = 1 << 30


def _vmid(mgr, name, project='default'):
    return mgr._cache['guest_keys'][(project, name)]


def _uuid(lab, name, project='default'):
    return lab.instance(name, project)['config']['volatile.uuid']


# -- the pools as storages ----------------------------------------------------------------

def test_the_pools_of_a_member_as_pve_storages(mgr):
    rows = mgr.get_storage_list('incus-1', formats=True)
    assert [r['storage'] for r in rows] == ['local']
    r = rows[0]
    assert (r['type'], r['node'], r['active'], r['enabled'], r['shared']) == ('dir', 'incus-1', 1, 1, False)
    assert (r['total'], r['used'], r['avail']) == (22 * GIB, 3 * GIB, 19 * GIB)
    assert r['formats'] == {'supported': ['raw'], 'default': 'raw'}
    for content in ('images', 'rootdir', 'iso'):
        assert [x['storage'] for x in mgr.get_storage_list('incus-1', content=content)] == ['local']
    # no Incus pool holds these: none, read and true
    for content in ('vztmpl', 'backup', 'snippets', 'import'):
        got = mgr.get_storage_list('incus-1', content=content)
        assert got == [] and not getattr(got, 'unavailable', False)
    assert mgr.get_storage_list('incus-9')['http_status'] == 404


def test_iso_content_needs_the_extension(db):
    with lab_fake(incus3='Online', without_extensions=('custom_volume_iso',)) as fake:
        m = manager(fake)
        try:
            assert m.get_storage_list('incus-1', content='iso') == []
            assert [r['storage'] for r in m.get_storage_list('incus-1', content='images')] == ['local']
            assert m.get_iso_list('incus-1') == []
        finally:
            m.stop()


def test_not_read_is_no_empty_list(db, lab):
    m = manager(lab)
    try:
        m._step_ok.pop('storage')
        m._step_errors['storage'] = 'storage pools answered 500'
        for got in (m.get_storage_list('incus-1'), m.get_datastore_content('local'), m.get_iso_list('incus-1'),
                    m.get_network_list('incus-1')):
            assert isinstance(got, UnreadList) and 'storage pools answered 500' in got.text, got
        got = m.get_datastores()
        assert isinstance(got, UnreadDict) and got.unavailable
        m.disconnect()
        got = m.get_storage_list('incus-1')
        assert isinstance(got, UnreadList) and got.offline
    finally:
        m.stop()


def test_a_usage_nobody_read_is_none_not_zero(db, lab):
    lab.fail('/1.0/cluster/members/incus-2/state', status=500, message='state broke', times=None)
    m = manager(lab)
    try:
        r = m.get_storage_list('incus-2')[0]
        assert (r['total'], r['used'], r['avail'], r['usage_unread'], r['active']) == (None, None, None, True, 0)
        # and no create dialog offers it
        assert m.get_storage_list('incus-2', content='images') == []
        assert m.get_storage_list('incus-1')[0]['total'] == 22 * GIB
    finally:
        m.stop()


def test_the_datastores_answer_has_the_pve_shape(mgr, lab):
    lab.add_pool('cp', driver='ceph')
    assert mgr.refresh_cache(force=True)
    got = mgr.get_datastores()
    assert set(got) == {'shared', 'local', 'nodes', 'offline_nodes', 'iso_max_bytes'}
    # the largest ISO an upload takes, for the page to refuse a larger file before it sends it
    assert got['iso_max_bytes'] == incus_storage.iso_max_bytes()
    assert got['nodes'] == ['incus-1', 'incus-2', 'incus-3'] and got['offline_nodes'] == []
    assert {n: [r['storage'] for r in rows] for n, rows in got['local'].items()} == \
        {'incus-1': ['local'], 'incus-2': ['local'], 'incus-3': ['local']}
    cp = next(r for r in got['shared'] if r['storage'] == 'cp')
    # no member reported its usage: not active anywhere, not a pool of 0 bytes
    assert cp['shared'] is True and cp['active_on'] == [] and cp['inactive_on'] == got['nodes']
    assert cp['total'] is None
    lab.set_member('incus-3', status='Offline')
    assert mgr.refresh_cache(force=True)
    got = mgr.get_datastores()
    assert got['offline_nodes'] == ['incus-3'] and got['local']['incus-3'][0]['node_offline'] is True


# -- volumes ------------------------------------------------------------------------------

@pytest.fixture
def vols(mgr, lab):
    """Custom volumes: one a VM owns, one attached to a container without an owner, an ISO
    on two members, one nobody uses, one in a project with volumes of its own."""
    lab.add_volume('local', 'data1', location='incus-2', content_type='block',
                   config={'size': '10GiB', 'user.pegaprox.owner': _uuid(lab, 'vm1')})
    lab.add_volume('local', 'att', location='incus-3')
    lab.instance('alp1')['devices']['att'] = {'type': 'disk', 'pool': 'local', 'source': 'att', 'path': '/srv'}
    for member in ('incus-1', 'incus-2'):
        lab.add_volume('local', 'alpine.iso', location=member, content_type='iso', config={'size': str(60 << 20)})
    lab.add_volume('local', 'orphan', location='incus-1')
    lab.add_project('tenant-c')
    lab.add_volume('local', 'cdata', project='tenant-c', location='incus-1')
    return mgr


def test_the_volumes_of_a_pool_in_one_call_with_the_vmid_of_their_guest(vols, lab):
    lab.clear_calls()
    rows = vols.get_datastore_content('local')
    asked = [c for c in lab.calls if c.path == '/1.0/storage-pools/local/volumes']
    assert len(asked) == 1 and asked[0].query.get('all-projects') == 'true'
    by = {r['volid']: r for r in rows}
    web = by['local/container/web1']
    assert (web['vmid'], web['type'], web['content'], web['format'], web['node']) == \
        (_vmid(vols, 'web1'), 'lxc', 'rootdir', 'subvol', 'incus-1')
    # the same name in tenant-a is another guest with its own vmid
    assert by['local/container/web1@tenant-a']['vmid'] == _vmid(vols, 'web1', 'tenant-a') != web['vmid']
    assert (by['local/virtual-machine/vm1']['vmid'], by['local/virtual-machine/vm1']['type']) == \
        (_vmid(vols, 'vm1'), 'qemu')
    # owned by vm1's uuid; attached to alp1 without an owner; nobody's
    assert (by['local/data1']['vmid'], by['local/data1']['content'], by['local/data1']['size']) == \
        (_vmid(vols, 'vm1'), 'images', 10 * GIB)
    assert by['local/att']['vmid'] == _vmid(vols, 'alp1') and by['local/att']['in_use'] is True
    assert by['local/orphan']['vmid'] is None and 'type' not in by['local/orphan']
    assert by['local/cdata@tenant-c']['project'] == 'tenant-c'
    isos = [r for r in rows if r['content'] == 'iso']
    assert {(r['node'], r['iso'], r['vmid']) for r in isos} == {('incus-1', 'local/alpine.iso', None),
                                                                 ('incus-2', 'local/alpine.iso', None)}
    # no URL of another guest goes out, the count only
    assert all('used_by' not in r for r in rows)


def test_the_volumes_of_one_member(vols):
    rows = vols.get_datastore_content('local', 'incus-2')
    assert {r['node'] for r in rows} == {'incus-2'}
    assert {r['volid'] for r in rows} >= {'local/data1', 'local/alpine.iso', 'local/virtual-machine/vm1'}
    assert vols.get_datastore_content('local', 'incus-9')['http_status'] == 404
    assert vols.get_datastore_content('nope')['http_status'] == 404


def test_a_volume_list_incus_did_not_answer_is_unread(vols, lab):
    lab.fail('/1.0/storage-pools/local/volumes', status=500, message='database is locked')
    got = vols.get_datastore_content('local')
    assert isinstance(got, UnreadList) and got.unavailable and 'database is locked' in got.text


def test_without_all_projects_the_default_project_is_listed(db):
    with lab_fake(incus3='Online', without_extensions=('storage_volumes_all_projects',)) as fake:
        m = manager(fake)
        try:
            rows = m.get_datastore_content('local')
            assert rows and {r['project'] for r in rows} == {'default'}
            asked = [c for c in fake.calls if c.path == '/1.0/storage-pools/local/volumes']
            assert asked and not any(c.query.get('all-projects') for c in asked)
            assert {c.query.get('project') for c in asked} == {'default'}
        finally:
            m.stop()


def test_the_isos_a_member_sees(vols):
    rows = vols.get_iso_list('incus-1')
    assert [(r['volid'], r['iso'], r['node'], r['size']) for r in rows] == \
        [('local/alpine.iso', 'local/alpine.iso', 'incus-1', 60 << 20)]
    assert vols.get_iso_list('incus-3') == []
    assert vols.get_iso_list('incus-1', 'nope')['http_status'] == 404


# -- delete -------------------------------------------------------------------------------

def test_an_admin_deletes_a_free_volume_on_its_member(vols, lab):
    lab.clear_calls()
    r = vols.delete_datastore_content('local', 'local/orphan', 'incus-1', caller=ADMIN)
    assert r['success'], r
    dele = [c for c in writes(lab)]
    assert [(c.method, c.path, c.query.get('target')) for c in dele] == \
        [('DELETE', '/1.0/storage-pools/local/volumes/custom/orphan', 'incus-1')]
    assert not any(n == 'orphan' for (_p, _pr, n, _l) in lab.volumes)


def test_a_volume_on_two_members_needs_the_node(vols, lab):
    r = vols.delete_datastore_content('local', 'local/alpine.iso', None, caller=ADMIN)
    assert (r['success'], r['http_status']) == (False, 409) and 'name the node' in r['error']
    assert vols.delete_datastore_content('local', 'local/alpine.iso', 'incus-2', caller=ADMIN)['success']
    assert [l for (_p, _pr, n, l) in lab.volumes if n == 'alpine.iso'] == ['incus-1']
    # the only one left is found without the node
    assert vols.delete_datastore_content('local', 'local/alpine.iso', None, caller=ADMIN)['success']


def test_a_volume_in_use_and_a_guests_own_are_not_deleted(vols, lab):
    lab.clear_calls()
    r = vols.delete_datastore_content('local', 'local/att', 'incus-3', caller=ADMIN)
    assert (r['http_status'], r['in_use']) == (409, True)
    r = vols.delete_datastore_content('local', 'local/container/web1', 'incus-1', caller=ADMIN)
    assert r['http_status'] == 400 and 'goes with its guest' in r['error']
    assert writes(lab) == []


def test_a_volume_of_another_project_is_deleted_there(vols, lab):
    assert vols.delete_datastore_content('local', 'local/cdata@tenant-c', 'incus-1', caller=ADMIN)['success']
    dele = writes(lab)[-1]
    assert dele.query.get('project') == 'tenant-c'


def test_a_user_deletes_no_iso_and_a_foreign_volume_reads_as_a_missing_one(vols, lab):
    lab.clear_calls()
    r = vols.delete_datastore_content('local', 'local/alpine.iso', 'incus-1', caller=USER)
    assert (r['http_status'], r['code']) == (403, 'INCUS_ADMIN_ONLY')
    foreign = vols.delete_datastore_content('local', 'local/att', 'incus-3', caller=USER)
    missing = vols.delete_datastore_content('local', 'local/ghost', 'incus-3', caller=USER)
    assert foreign['code'] == missing['code'] == 'INCUS_FOREIGN_VOLUME'
    assert foreign['http_status'] == missing['http_status'] == 403
    assert foreign['error'].replace('att', 'X') == missing['error'].replace('ghost', 'X')
    assert writes(lab) == []
    # a free one of nobody's is the user's to delete
    assert vols.delete_datastore_content('local', 'local/orphan', 'incus-1', caller=USER)['success']


@pytest.mark.parametrize('caller,code', [(None, 'INCUS_NO_CALLER'), (CONFINED, 'INCUS_CONFINED')])
def test_no_caller_and_a_confined_one_delete_nothing_and_ask_nothing(vols, lab, caller, code):
    lab.clear_calls()
    r = vols.delete_datastore_content('local', 'local/data1', 'incus-2', caller=caller)
    assert (r['http_status'], r['code']) == (403, code)
    assert lab.calls == []


@pytest.mark.parametrize('volid', ['other/orphan', 'local', 'local/a/b/c', 'local/../x', 'local/x@bad/project',
                                   'local/orphan@'])
def test_a_volid_that_is_none_is_refused(vols, lab, volid):
    lab.clear_calls()
    r = vols.delete_datastore_content('local', volid, 'incus-1', caller=ADMIN)
    if volid == 'local/orphan@':
        # an empty project is the default one
        assert r['success'], r
        return
    assert r['http_status'] == 400, r
    assert writes(lab) == []


def test_volid_round_trip():
    for args in (('local', 'custom', 'iso1', 'default'), ('local', 'custom', 'x', 'tenant-a'),
                 ('p', 'container', 'web1', 'default'), ('p', 'virtual-machine', 'vm1', 'tenant-b')):
        assert incus_storage.parse_volid(incus_storage.make_volid(*args)) == args


# -- through the routes -------------------------------------------------------------------

def test_the_routes_answer_with_the_pools_and_volumes(app_lab, seed):
    from test_ha_api import _admin
    api, m, lab = app_lab
    admin = _admin(api, seed)
    r = admin.get(f'/api/clusters/{CID}/nodes/incus-1/storage?content=images')
    assert r.status_code == 200 and [x['storage'] for x in r.get_json()] == ['local']
    r = admin.get(f'/api/clusters/{CID}/datastores')
    assert r.status_code == 200 and set(r.get_json()) >= {'shared', 'local'}
    r = admin.get(f'/api/clusters/{CID}/datastores/local/content')
    assert r.status_code == 200 and any(x['volid'] == 'local/container/web1' for x in r.get_json())
    r = admin.get(f'/api/clusters/{CID}/nodes/incus-1/isos')
    assert r.status_code == 200 and r.get_json() == []


def test_a_confined_caller_sees_the_volumes_of_its_guests_only(app_lab, seed):
    api, m, lab = app_lab
    lab.add_volume('local', 'data1', location='incus-2', config={'user.pegaprox.owner': _uuid(lab, 'vm1')})
    lab.add_volume('local', 'other', location='incus-2',
                   config={'user.pegaprox.owner': _uuid(lab, 'web1', 'tenant-a')})
    lab.add_volume('local', 'boot.iso', location='incus-2', content_type='iso', config={'size': '1000'})
    vm1 = _vmid(m, 'vm1')
    seed.user('carol', role='user')
    seed.vm_acl(CID, vm1, ['carol'])
    carol = api.as_user(seed.db.get_user('carol') | {'username': 'carol'})
    r = carol.get(f'/api/clusters/{CID}/datastores/local/content')
    assert r.status_code == 200, r.get_json()
    rows = r.get_json()
    # the node of its guest, its guest's volumes and the shared ISO; not web1's of tenant-a
    assert {x['node'] for x in rows} == {'incus-2'}
    assert {x['volid'] for x in rows} == {'local/virtual-machine/vm1', 'local/data1', 'local/boot.iso'}
    lab.clear_calls()
    r = carol.delete(f'/api/clusters/{CID}/datastores/local/content/local/data1?node=incus-2')
    assert r.status_code == 403
    assert writes(lab) == []


def test_the_delete_route_audits_what_went(app_lab, seed, db):
    from test_ha_api import _admin
    api, m, lab = app_lab
    lab.add_volume('local', 'orphan', location='incus-1')
    admin = _admin(api, seed)
    r = admin.delete(f'/api/clusters/{CID}/datastores/local/content/local/orphan?node=incus-1')
    assert r.status_code == 200, r.get_json()
    assert not any(n == 'orphan' for (_p, _pr, n, _l) in lab.volumes)
    rows = db.get_audit_log(limit=20, action='storage.content_deleted')
    assert any('local/orphan' in str(row) for row in rows), rows


def test_the_datacenter_list_of_pools_is_an_error_until_the_pools_were_read(app_lab, seed):
    from test_ha_api import _admin
    api, m, _lab = app_lab
    admin = _admin(api, seed)
    r = admin.get(f'/api/clusters/{CID}/datacenter/storage')
    assert r.status_code == 200 and [(x['storage'], x['node']) for x in r.get_json()] == \
        [('local', 'incus-1'), ('local', 'incus-2'), ('local', 'incus-3')]
    m._step_ok.pop('storage')
    r = admin.get(f'/api/clusters/{CID}/datacenter/storage')
    assert r.status_code == 502 and 'were not read yet' in r.get_json()['error'], r.get_json()
