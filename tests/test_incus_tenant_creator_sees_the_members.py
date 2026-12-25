"""A tenant that makes guests on an Incus cluster sees the members its create may go to (#542,
phase 3b), also before it has a guest there.

A caller confined to projects saw the members its guests run on only. A tenant whose granted
project held no guest yet (tenant-b of the lab, seen on Incus 7.0.2) saw none, and the create
wizard had no member to read the images, the pools and the networks of: it said "Loading..."
for good, while the create route itself takes any member. Now a confined caller with vm.create
and a grant on a project that carries vm.create or pool.admin gets every member in nodes-status
and reads the pools, networks and ISOs of any of them. One without such a grant, or without
vm.create, still sees the members of its guests only.

Against the protocol fake (tests/_incus_fake.py), through the real routes. MK Dec 2026
"""
from _incus_projects_env import CID, app_lab, lab, listed, tenant  # noqa: F401

MEMBERS = ['incus-1', 'incus-2', 'incus-3']


def _members(client):
    r = client.get(f'/api/clusters/{CID}/nodes-status')
    assert r.status_code == 200, r.get_json()
    return sorted(n['node'] for n in r.get_json())


def _reads(client, node):
    return {what: client.get(f'/api/clusters/{CID}/nodes/{node}/{what}').status_code
            for what in ('storage?content=rootdir', 'networks', 'isos')}


def test_a_tenant_with_a_create_grant_and_no_guest_sees_every_member(app_lab, seed):
    api, _m, _lab = app_lab
    tina = tenant(api, seed, 'tina', {'tenant-b': ['pool.view', 'vm.create']})
    assert _members(tina) == MEMBERS
    for node in MEMBERS:
        assert set(_reads(tina, node).values()) == {200}, node
    # the images of a member it has no guest on, for the wizard's first step
    r = tina.get(f'/api/clusters/{CID}/nodes/incus-3/templates')
    assert r.status_code == 200 and r.get_json(), r.get_json()


def test_pool_admin_counts_as_a_create_grant(app_lab, seed):
    api, _m, _lab = app_lab
    pam = tenant(api, seed, 'pam', {'tenant-b': ['pool.admin']})
    assert _members(pam) == MEMBERS


def test_without_a_create_grant_or_without_vm_create_only_the_members_of_its_guests(app_lab, seed):
    api, _m, _lab = app_lab
    vic = tenant(api, seed, 'vic', {'tenant-b': ['pool.view', 'vm.start']})
    assert _members(vic) == []
    assert set(_reads(vic, 'incus-1').values()) == {403}
    # the grant carries vm.create, the account does not: it makes no guest, so no member either
    nia = tenant(api, seed, 'nia', {'tenant-b': ['pool.view', 'vm.create']}, permissions=[])
    assert _members(nia) == []
    assert set(_reads(nia, 'incus-3').values()) == {403}
    # a grant on tenant-a, where web1 runs on incus-2, without a create grant: incus-2 only
    ann = tenant(api, seed, 'ann', {'tenant-a': ['pool.view']})
    assert _members(ann) == ['incus-2']
    assert _reads(ann, 'incus-2')['networks'] == 200
    assert set(_reads(ann, 'incus-1').values()) == {403}
