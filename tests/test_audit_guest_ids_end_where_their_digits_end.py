"""The id of a guest in an audit row ends at its last digit: 'qemu/1001' is not about guest 100.

A caller that a VM ACL or a pool grant confines to some guests of a cluster gets, from
GET /api/clusters/<id>/audit, the rows that name one of their guests. The route looked for
the ids in each row's text as substrings, and 'qemu/<vmid>' and 'lxc/<vmid>' had nothing
after the number. Whoever held guest 100 read the backup, console, terminal, unlock and
restore rows of 1000-1009, 10000-10099 and onwards, with the acting account and its address.
The ?vmid= filter of the same route, which a guest's History tab sends, had the same two.

Both now read the ids out of the text as the timeline does for the same rows (_guests_in).
"""
import time

import pytest

import pegaprox.utils.rbac as rbac
from pegaprox.utils.audit import log_audit

CID = 'cluster_1'
_CN = 'hosting'
ROUTE = f'/api/clusters/{CID}/audit'

# the rows that spell a guest as <type>/<vmid>, as vms.py, pbs.py and batch_restore.py write them
SLASH_ROWS = [
    ('backup.created', 'Started backup for {g}'),
    ('backup.file_restore', "Restored '/etc/hosts' from pbs:backup/vm/7/2026-11-01T00:00:00Z to {g}:/root"),
    ('vm.console', 'VNC console opened: {g} on pve1'),
    ('vm.console', 'SPICE console opened: {g} on pve1'),
    ('vm.console', 'VNC poll session opened: {g} on pve1'),
    ('vm.unlock', 'Unlocked {g} on pve1 (was: backup)'),
    ('vm.terminal', 'Terminal opened: {g} on pve1'),
    ('backup.restored', 'Restoring pbs:backup/vm/7/2026-11-01T00:00:00Z \u2192 {g} on pve1 (mode=new)'),
    ('backup.restored', 'Restoring pbs:backup/vm/7/2026-11-01T00:00:00Z -> {g} on pve1 (mode=new, batch 3)'),
]
MINE = ('qemu/100', 'lxc/100')
# one digit more, two more, one in front
THEIRS = ('qemu/1001', 'lxc/1000', 'qemu/10042', 'lxc/2100')


@pytest.fixture
def trail(api):
    m = api.make_fake_manager(cluster_id=CID)
    m.config.name = _CN
    api.set_manager(CID, m)
    for guest in MINE + THEIRS:
        for action, text in SLASH_ROWS:
            log_audit('dave', action, text.format(g=guest), cluster=_CN)
    log_audit('provider', 'vm.acl_updated', 'VM 100 ACL updated: 1 users, 0 perms', cluster=_CN)
    log_audit('provider', 'vm.acl_updated', 'VM 1001 ACL updated: 1 users, 0 perms', cluster=_CN)
    log_audit('dave', 'vm.start', 'Started VM 300', cluster=_CN)
    log_audit('dave', 'user.login', 'Login from 10.0.0.9', cluster=_CN)
    return api


def _details(resp):
    assert resp.status_code == 200, resp.get_data(as_text=True)
    return [e.get('details') or '' for e in resp.get_json()]


def _named(details, guest):
    return [d for d in details if f'{guest} ' in d or f'{guest}:' in d]


def _acl_caller(seed):
    # a hosting customer: role user, a tenant that owns no cluster, one VM ACL row
    seed.tenant('customers', clusters=[])
    carol = seed.user('carol', role='user', tenant_id='customers')
    seed.vm_acl(CID, 100, ['carol'])
    rbac.invalidate_vm_acls_cache()
    return carol


def _pool_caller(seed, role):
    seed.tenant('tenant_x', clusters=[CID])
    mallory = seed.user('mallory', role=role, tenant_id='tenant_x')
    seed.pool(CID, 'pool_1', 'mallory', ['pool.view', 'vm.view', 'vm.console'])
    with rbac._pool_cache_lock:
        rbac._pool_membership_cache[CID] = {
            'data': {'100:qemu': 'pool_1'}, 'timestamp': time.time(), 'refreshing': False}
    return mallory


def _only_guest_100(details):
    for guest in THEIRS:
        assert _named(details, guest) == [], f"a caller held to guest 100 read the rows of {guest}"
    assert not any('VM 1001' in d or 'VM 300' in d or 'Login from' in d for d in details), details
    for guest in MINE:
        assert len(_named(details, guest)) == len(SLASH_ROWS), f"the rows of {guest} went missing"
    assert any(d.startswith('VM 100 ACL updated') for d in details), details


def test_a_vm_acl_caller_gets_no_row_of_a_guest_whose_id_begins_with_theirs(trail, seed):
    carol = trail.as_user(_acl_caller(seed))
    _only_guest_100(_details(carol.get(f'{ROUTE}?limit=1000')))


def test_nor_in_the_history_of_their_guest(trail, seed):
    carol = trail.as_user(_acl_caller(seed))
    _only_guest_100(_details(carol.get(f'{ROUTE}?vmid=100&limit=1000')))


@pytest.mark.parametrize('role', ['viewer', 'user'])
def test_a_pool_caller_gets_no_row_of_a_guest_whose_id_begins_with_theirs(trail, seed, role):
    mallory = trail.as_user(_pool_caller(seed, role))
    _only_guest_100(_details(mallory.get(f'{ROUTE}?limit=1000')))


def test_the_history_of_guest_100_has_no_row_of_1001(trail, seed):
    root = trail.as_user(seed.user('root', role='admin'))
    details = _details(root.get(f'{ROUTE}?vmid=100&limit=1000'))
    for guest in THEIRS:
        assert _named(details, guest) == [], f"the history of guest 100 listed the rows of {guest}"
    for guest in MINE:
        assert len(_named(details, guest)) == len(SLASH_ROWS)


def test_the_history_of_the_longer_id_is_its_own(trail, seed):
    root = trail.as_user(seed.user('root', role='admin'))
    details = _details(root.get(f'{ROUTE}?vmid=1001&limit=1000'))
    assert len(_named(details, 'qemu/1001')) == len(SLASH_ROWS)
    assert _named(details, 'qemu/100') == [] and _named(details, 'qemu/10042') == []


def test_a_vmid_that_is_no_number_is_no_error(trail, seed):
    root = trail.as_user(seed.user('root', role='admin'))
    for odd in ('vm-12', '10\u00b2'):
        assert _details(root.get(ROUTE, query_string={'vmid': odd})) == []


def test_an_admin_keeps_the_whole_trail(trail, seed):
    root = trail.as_user(seed.user('root', role='admin'))
    details = _details(root.get(f'{ROUTE}?limit=1000'))
    assert len(details) == len(SLASH_ROWS) * len(MINE + THEIRS) + 4
