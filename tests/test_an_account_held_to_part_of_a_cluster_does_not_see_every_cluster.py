"""An account a VM ACL row or a pool grant holds to part of a cluster does not see every
cluster, whether or not a tenant limits it.

The automated installations, the updater, the HA group and the broadcast banners are for
accounts that see every cluster (auto_install._sees_every_cluster). That asked the tenant
alone: an account of the default tenant without a cluster list passed, even one an ACL
row held to a single guest. With autoinstall.view and autoinstall.manage it read the root
password of a profile and set the one of the next host installed from it. The rule now
asks every cluster the installation knows (helpers.clusters_seen_whole), as the PBS
verify schedule and the push alerts already did. MK Jan 2027
"""
import types

import pytest

import pegaprox.globals as ppglobals
from test_automated_installations import _create, _flag
from test_updater_is_installation_wide import ROUTES, _call, offline  # noqa: F401

BOTH = ['autoinstall.view', 'autoinstall.manage']


def _hold(seed, held_by, name, monkeypatch):
    if held_by == 'vm_acl':
        seed.vm_acl('cluster_1', 100, [name])
    elif held_by == 'pool_grant':
        seed.pool('cluster_1', 'web', name, ['pool.view'])
    else:
        # the rows of an ESXi host, which has no cluster manager
        monkeypatch.setitem(ppglobals.vmware_managers, 'esxi1', types.SimpleNamespace(linked_clusters=[]))
        seed.vm_acl('vmware:esxi1', 12, [name])


@pytest.mark.parametrize('held_by', ['vm_acl', 'pool_grant', 'esxi_row'])
def test_the_profiles_and_their_root_passwords_are_not_for_it(api, seed, held_by, monkeypatch):
    api.set_manager('cluster_1', api.make_fake_manager('cluster_1'))
    free = seed.user('ops', role='user', permissions=BOTH)
    held = seed.user('portal', role='viewer', permissions=BOTH)
    _hold(seed, held_by, 'portal', monkeypatch)
    created = _create(api.as_user(free))
    assert _flag(api, free) == 'manage'
    assert _flag(api, held) == ''
    c = api.as_user(held)
    assert c.get('/api/auto-install/profiles').status_code == 403
    one = c.get(f"/api/auto-install/profiles/{created['id']}")
    assert one.status_code == 403 and b'root-password' not in one.data
    assert c.put(f"/api/auto-install/profiles/{created['id']}", json={'answer': 'x'}).status_code == 403


def test_a_cluster_without_a_loaded_manager_counts_as_well(api, seed):
    """A stored cluster whose manager did not start carries its rows all the same."""
    seed.db.execute('''INSERT INTO clusters (id, name, host, user, pass_encrypted)
                       VALUES ('cluster_idle', 'idle', '10.0.0.9', 'root@pam', 'x')''')
    held = seed.user('portal', role='viewer', permissions=BOTH)
    seed.vm_acl('cluster_idle', 100, ['portal'])
    assert api.as_user(held).get('/api/auto-install/profiles').status_code == 403


def test_an_account_no_row_names_and_an_admin_keep_them(api, seed):
    api.set_manager('cluster_1', api.make_fake_manager('cluster_1'))
    seed.vm_acl('cluster_1', 100, ['somebody'])
    for user in (seed.user('ops', role='user', permissions=BOTH), seed.user('root', role='admin')):
        assert api.as_user(user).get('/api/auto-install/profiles').status_code == 200
        assert _flag(api, user) == 'manage'


@pytest.mark.parametrize('method,path,body', ROUTES, ids=[r[1] for r in ROUTES])
def test_the_updater_turns_it_away(api, seed, offline, method, path, body):  # noqa: F811
    api.set_manager('cluster_1', api.make_fake_manager('cluster_1'))
    u = seed.user('portal', role='viewer', permissions=['update.manage'])
    seed.vm_acl('cluster_1', 100, ['portal'])
    r = _call(api.as_user(u), method, path, body)
    assert r.status_code == 403, r.get_data(as_text=True)


def test_the_banners_are_not_for_it(api, seed):
    from pegaprox.api.ha import _unconfined
    from pegaprox.utils.auth import build_authz_user
    api.set_manager('cluster_1', api.make_fake_manager('cluster_1'))
    seed.user('root', role='admin')
    seed.user('ops', role='user')
    seed.vm_acl('cluster_1', 100, ['ops'])
    assert _unconfined(build_authz_user('root', {})) is True
    assert _unconfined(build_authz_user('ops', {})) is False
