"""The content of an Incus pool (get_datastore_content and its route).

A pool with more volumes than one answer lists (MAX_VOLUMES) says so: the rows carry cut and
the route sends X-PegaProx-Cut, the list is not cut in silence. The ISO list looks at every
custom volume of a pool, an ISO listed late among thousands of disks is still listed. A caller
confined to some guests gets the rows of their guests and the ISOs and images every guest may
use; a row of nobody's (a custom volume without an owner tag, of any project) is not theirs.

On the lab fake. MK Dec 2026 (#542, phase 2)
"""
from _incus_infra_env import ADMIN, CID, _no_claims_left, app_lab, lab, listed, mgr  # noqa: F401
from pegaprox.core import incus_storage


def _names(rows):
    return {r['name'] for r in rows}


def test_a_pool_with_more_volumes_than_one_answer_says_so(mgr, lab, monkeypatch):
    for i in range(6):
        lab.add_volume('local', f'disk{i}', location='incus-1')
    whole = mgr.get_datastore_content('local')
    assert whole.cut is None and len(whole) > 6
    monkeypatch.setattr(incus_storage, 'MAX_VOLUMES', 3)
    rows = mgr.get_datastore_content('local')
    assert len(rows) == 3 and rows.cut == 3
    assert rows == whole[:3]


def test_the_route_sends_the_cut(app_lab, seed, monkeypatch):
    from test_ha_api import _admin
    api, _m, lab = app_lab
    admin = _admin(api, seed)
    r = admin.get(f'/api/clusters/{CID}/datastores/local/content')
    assert r.status_code == 200 and 'X-PegaProx-Cut' not in r.headers
    for i in range(6):
        lab.add_volume('local', f'disk{i}', location='incus-1')
    monkeypatch.setattr(incus_storage, 'MAX_VOLUMES', 3)
    r = admin.get(f'/api/clusters/{CID}/datastores/local/content')
    assert r.status_code == 200 and len(r.get_json()) == 3 and r.headers.get('X-PegaProx-Cut') == '3'


def test_an_iso_listed_after_many_disks_is_still_an_iso_of_the_pool(mgr, lab, monkeypatch):
    for i in range(5):
        lab.add_volume('local', f'disk{i}', location='incus-1')
    lab.add_volume('local', 'late.iso', location='incus-1', content_type='iso', config={'size': '10MiB'})
    monkeypatch.setattr(incus_storage, 'MAX_VOLUMES', 3)
    assert 'late.iso' in _names(mgr.get_iso_list('incus-1'))


def test_a_confined_caller_gets_no_row_of_nobodys(app_lab, seed):
    from test_ha_api import _admin
    api, m, lab = app_lab
    lab.add_volume('local', 'loose', location='incus-2', description='payroll export of tenant b')
    lab.add_volume('local', 'boot.iso', location='incus-2', content_type='iso', config={'size': '10MiB'})
    vm1 = m._cache['guest_keys'][('default', 'vm1')]
    seed.user('carol', role='user')
    seed.vm_acl(CID, vm1, ['carol'])
    carol = api.as_user(seed.db.get_user('carol') | {'username': 'carol'})
    url = f'/api/clusters/{CID}/datastores/local/content?node=incus-2'
    r = carol.get(url)
    assert r.status_code == 200, r.data
    rows = r.get_json()
    assert 'loose' not in _names(rows) and 'payroll' not in r.get_data(as_text=True)
    assert 'boot.iso' in _names(rows)
    assert {x['vmid'] for x in rows if x['vmid'] is not None} == {vm1}
    # the whole cluster's operator sees it
    assert 'loose' in _names(_admin(api, seed).get(url).get_json())
