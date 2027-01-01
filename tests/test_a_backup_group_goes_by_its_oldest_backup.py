"""A route on a whole PBS backup group is the caller's once every backup in it is of today's guest.

The notes of a backup group, and a prune of one, act on every backup the group holds. Once
the VMID had lost its guest a single time, they were refused to each caller confined on the
cluster for good, however new the backups in the group were, while the group listing went on
showing the group. Now such a route lists the group (pbs._group_taken) and goes by its oldest
backup: while a backup the earlier guest left is in it, it stays refused, once they are all
of today's guest it is the caller's again. A group without a backup, or one that cannot be
listed, is still refused. MK Jan 2027
"""
import pytest

from pegaprox.utils.rbac import invalidate_vm_acls_cache

from tests.test_a_backup_is_asked_which_guest_of_its_vmid_it_is_of import (  # noqa: F401 (fixtures)
    AFTER, BEFORE, PERMS, backup_time, changed_hands, cluster, pbs)

STORE = '/api/pbs/pbs_1/datastores/store1'
GROUP = {'backup-type': 'vm', 'backup-id': '200'}


@pytest.fixture
def desk(api, seed, pbs, changed_hands):
    """The hoster's customer desk, confined to today's VM 200 by a VM ACL."""
    seed.vm_acl('cluster_1', 200, ['desk'])
    invalidate_vm_acls_cache()
    pbs.get_group_notes.return_value = {'data': 'nightly, keep 7'}
    pbs.set_group_notes.return_value = {'data': None}
    return api.as_user(seed.user('desk', role='user', tenant_id='hoster', permissions=PERMS))


def _holds(pbs, *volids):
    pbs.get_snapshots.return_value = {'data': [
        {'backup-type': 'vm', 'backup-id': '200', 'backup-time': backup_time(v), 'files': []} for v in volids]}


def _notes(client):
    return (client.get(f'{STORE}/group-notes', query_string=GROUP).status_code,
            client.put(f'{STORE}/group-notes', json=dict(GROUP, notes='mine')).status_code)


def test_a_group_of_todays_guest_only_is_the_callers(desk, pbs):
    _holds(pbs, AFTER)
    assert _notes(desk) == (200, 200)
    assert pbs.set_group_notes.called
    # asked about that group, in its namespace, once per request
    assert pbs.get_snapshots.call_count == 2
    _, kw = pbs.get_snapshots.call_args
    assert kw['backup_type'] == 'vm' and kw['backup_id'] == '200'


def test_a_group_that_still_holds_a_backup_of_the_earlier_guest_is_refused(desk, pbs):
    _holds(pbs, AFTER, BEFORE)
    assert _notes(desk) == (403, 403)
    assert not pbs.set_group_notes.called


@pytest.mark.parametrize('listing', [
    {'data': []},
    {'error': 'HTTP 500', 'status_code': 500},
    {'data': [{'backup-type': 'vm', 'backup-id': '200', 'backup-time': None}]},
])
def test_a_group_without_a_backup_or_that_cannot_be_listed_is_refused(desk, pbs, listing):
    pbs.get_snapshots.return_value = listing
    assert _notes(desk) == (403, 403)


def test_the_group_is_listed_only_for_a_confined_caller(api, seed, pbs, changed_hands):
    _holds(pbs, AFTER, BEFORE)
    pbs.get_group_notes.return_value = {'data': 'notes'}
    pbs.set_group_notes.return_value = {'data': None}
    olga = api.as_user(seed.user('olga', role='user', tenant_id='hoster', permissions=PERMS))
    assert _notes(olga) == (200, 200)
    assert not pbs.get_snapshots.called


def test_a_confined_caller_does_not_prune_a_group_at_all(api, seed, desk, pbs):
    # pruning stays with who holds the whole backup server (require_pbs_wide), whichever
    # guest the backups in the group are of
    _holds(pbs, AFTER)
    seed.vm_acl('cluster_1', 200, ['desk', 'pruner'])
    invalidate_vm_acls_cache()
    pruner = api.as_user(seed.user('pruner', role='user', tenant_id='hoster',
                                   permissions=PERMS + ['pbs.datastore.prune']))
    r = pruner.post(f'{STORE}/prune', json={'backup_type': 'vm', 'backup_id': '200', 'keep_last': 1})
    assert r.status_code == 403 and 'whole backup server' in r.get_json()['error']
    assert not pbs.prune_datastore.called
